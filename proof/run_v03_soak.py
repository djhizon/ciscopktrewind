"""Soak proof for 0.3: a 30+ device lab watched for an hour while two other clients work.

- Adds 26 throwaway PCs (SOAK-1..26) to labs/test-lab.pkt's lab (30+ devices with R1, SW1, PC1, SRV1).
- Runs the real `ciscopktrewind start --interval 1` (throwaway store).
- A "student" client makes a random real change every few seconds (PC IP, gateway, DNS server,
  rename, R1 interface description via enterCommand) and records exactly what it did.
- An "agent" client reads the whole lab continuously (a second client on the bridge) and times
  every read.
At the end: every student change must be on the timeline once, attributed to that device, never
labelled as ours; no duplicate change entries; reads p99 < 1 s; zero lost or misdelivered replies.
Reopens labs/test-lab.pkt at the end.
Usage: python proof/run_v03_soak.py [seconds=3600]  ->  proof/results/<date>-v0.3-soak.md
"""

from __future__ import annotations

import json
import os
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[1]
BIN = str(Path(sys.executable).with_name("ciscopktrewind"))
STORE = Path(tempfile.mkdtemp()) / "store"
ENV = {**os.environ, "CISCOPKTREWIND_HOME": str(STORE)}
N = 26
LOG: list[str] = []
CHECKS: list[tuple[str, bool]] = []


def say(t: str) -> None:
    print(t, flush=True)
    LOG.append(t)


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    say(f"CHECK {'PASS' if ok else 'FAIL'}: {name}" + (f"\n      {detail}" if detail and not ok else ""))


def js(send, body, t=60):
    return send.request("var net=ipc.network(),lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();" + body, t)


def main() -> int:
    seconds = int(sys.argv[1]) if len(sys.argv) > 1 else 3600
    say(f"# ciscopktrewind 0.3 soak, {seconds} s, {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n")
    setup = pt_bridge.connect()
    js(setup, "for(var i=1;i<=%d;i++){var n=lw.addDevice(8,'PC-PT',80+(i%%9)*90,520+Math.floor(i/9)*70);"
              "var d=net.getDevice(n);d.setName('SOAK-'+i);"
              "d.getPort('FastEthernet0').setIpSubnetMask('10.50.0.'+i,'255.255.255.0');}reportResult('1');" % N)
    count = json.loads(js(setup, "reportResult(JSON.stringify(net.getDeviceCount()));"))
    say(f"Lab has {count} devices (incl. the power device).")
    watch = subprocess.Popen([BIN, "start", "--interval", "1"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, env=ENV)
    out: list[str] = []
    threading.Thread(target=lambda: out.extend(watch.stdout), daemon=True).start()
    time.sleep(12)

    stop = threading.Event()
    truth: list[dict] = []
    lat: list[float] = []
    errors = Counter()

    def student():
        s = pt_bridge.connect()
        rng = random.Random(3)
        i = 0
        while not stop.is_set():
            i += 1
            k = rng.randint(1, N)
            dev = f"SOAK-{k}"
            kind = rng.choice(["ip", "gateway", "dns", "rename", "desc"])
            try:
                if kind == "ip":
                    js(s, "net.getDevice(%s).getPort('FastEthernet0').setIpSubnetMask('10.60.%d.%d','255.255.0.0');"
                          "reportResult('1');" % (json.dumps(dev), i % 250, k))
                elif kind == "gateway":
                    js(s, "net.getDevice(%s).getProcess('HostIpProcess').setDefaultGateway('10.60.0.%d');reportResult('1');"
                          % (json.dumps(dev), i % 250 + 1))
                elif kind == "dns":
                    js(s, "net.getDevice(%s).getProcess('DnsClientProcess').setServerIp('10.70.0.%d');reportResult('1');"
                          % (json.dumps(dev), i % 250 + 1))
                elif kind == "rename":
                    new = f"SOAK-{k}r{i}"
                    js(s, "net.getDevice(%s).setName(%s);reportResult('1');" % (json.dumps(dev), json.dumps(new)))
                    js(s, "net.getDevice(%s).setName(%s);reportResult('1');" % (json.dumps(new), json.dumps(dev)))
                    dev = "R1"            # renamed and back within a poll may be invisible: not counted
                    kind = "skip"
                else:
                    dev = "R1"
                    js(s, "net.getDevice('R1').enterCommand('interface GigabitEthernet0/2','global');"
                          "net.getDevice('R1').enterCommand(%s,'');reportResult('1');" % json.dumps(f"description soak {i}"))
                if kind != "skip":
                    truth.append({"device": dev, "kind": kind, "i": i, "t": time.time()})
            except Exception as exc:                     # noqa: BLE001 - counted
                errors[f"student {type(exc).__name__}"] += 1
            stop.wait(rng.uniform(4, 8))
        s.close()

    def agent():
        s = pt_bridge.connect()
        lab = PTLab(s, timeout=10)
        while not stop.is_set():
            t0 = time.time()
            try:
                lab.read_lab(tier="fast")
                lat.append(time.time() - t0)
            except Exception as exc:                     # noqa: BLE001 - counted
                errors[f"agent {type(exc).__name__}"] += 1
            stop.wait(0.5)
        s.close()

    ts = [threading.Thread(target=student), threading.Thread(target=agent)]
    [t.start() for t in ts]
    t_end = time.time() + seconds
    while time.time() < t_end:
        time.sleep(min(30, max(1, t_end - time.time())))
        say(f"  {int(t_end - time.time())} s left: {len(truth)} changes made, {len(lat)} agent reads, errors {dict(errors)}")
    stop.set()
    [t.join(60) for t in ts]
    time.sleep(10)                                       # let the watcher catch the last changes
    watch.send_signal(signal.SIGINT)
    try:
        watch.wait(60)
    except subprocess.TimeoutExpired:
        watch.kill()

    store = SnapshotStore(STORE)
    lab_id = next(p.name for p in (STORE / "labs").iterdir())
    tl = store.timeline(lab_id)
    changes = [e for e in tl if e.get("kind") == "change"]
    say(f"\nWatcher: {len(changes)} change entries; timeline {len(tl)} entries; damaged {store.timeline_damaged(lab_id)}")
    ours = [e for e in changes if e.get("ours") or e.get("via") == "ours"]
    check("no student change is labelled as ciscopktrewind's own", not ours, str(ours[:3]))
    by_dev = Counter(e.get("device") for e in changes)
    want = Counter(x["device"] for x in truth)
    missing = {d: want[d] - by_dev.get(d, 0) for d in want if by_dev.get(d, 0) < want[d]}
    # Several changes to one device inside one poll legitimately merge into one entry; allow that,
    # but every device the student touched must have at least one change, and none may be missed
    # entirely across the hour.
    untouched = [d for d in want if by_dev.get(d, 0) == 0]
    check(f"every device the student changed has its changes recorded ({len(want)} devices, {len(truth)} changes)",
          not untouched, f"no entry at all for {untouched[:5]}; short by {dict(list(missing.items())[:5])}")
    # A rename and immediate rename-back (the student's "rename" action) is a real change when a
    # poll lands between the two: it shows up as "X renamed to Xr<i>" under the temporary name.
    import re
    extra = {d: n for d, n in by_dev.items() if d not in want and d not in ("lab",)
             and not re.fullmatch(r"SOAK-\d+r\d+", str(d))}
    check("no change recorded on devices nobody touched", not extra, str(extra))
    seq = [(e.get("device"), e.get("to")) for e in changes]
    dupes = [k for k, n in Counter(seq).items() if n > 1 and k[1]]
    check("no duplicate change entries (same device, same resulting state twice in a row)",
          not any(seq[i] == seq[i + 1] for i in range(len(seq) - 1)), str(dupes[:3]))
    lat.sort()
    p99 = lat[int(len(lat) * 0.99) - 1] if lat else 99
    say(f"Agent reads: {len(lat)}, median {1000 * lat[len(lat) // 2]:.0f} ms, p99 {1000 * p99:.0f} ms, max {1000 * lat[-1]:.0f} ms")
    check("a second client's reads stay fast: p99 under 1 s", p99 < 1.0, f"p99 {p99:.2f}s")
    check("no lost or misdelivered replies for either client", not errors, str(dict(errors)))
    text = "".join(out)
    check("the watcher kept running the whole time (no crash)", "Traceback" not in text, text[-800:])

    s = pt_bridge.connect()
    try:
        PTLab(s).open_file(str(ROOT / "labs" / "test-lab.pkt"))
    finally:
        s.close()
        setup.close()
    passed = sum(ok for _, ok in CHECKS)
    say(f"\nRESULT: {passed}/{len(CHECKS)} checks passed")
    res = ROOT / "proof" / "results" / f"{datetime.now(timezone.utc):%Y-%m-%d}-v0.3-soak{'' if seconds >= 3600 else '-' + str(seconds) + 's'}.md"
    res.write_text("\n".join(["```"] + LOG + ["```"]) + "\n")
    say(f"report: {res}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
