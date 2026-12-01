"""Proof run for 0.1: the easy path, undo and rewind, through the installed command.

A scripted student breaks the lab while `ciscopktrewind start` watches; then three
`undo`s and a `rewind` must put everything back, checked by reading the lab directly:
  R1/SW1 configs (undo), PC1's cable and IP and an added device (rewind only in 0.1).
Throwaway store; leaves the lab as found (reopens labs/test-lab.pkt).
Needs Packet Tracer with labs/test-lab.pkt open and the MCP Control Center connected.
Usage: python proof/run_v01.py   ->  proof/results/<date>-v0.1.md
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab, PTTransport

ROOT = Path(__file__).resolve().parents[1]
BIN = str(Path(sys.executable).with_name("ciscopktrewind"))
ENV = {**os.environ, "CISCOPKTREWIND_HOME": tempfile.mkdtemp() + "/store"}
LOG: list[str] = []
CHECKS: list[tuple[str, bool]] = []


def say(text: str) -> None:
    print(text, flush=True)
    LOG.append(text)


def cpr(*args: str) -> str:
    r = subprocess.run([BIN, *args], capture_output=True, text=True, env=ENV, timeout=300)
    out = (r.stdout + r.stderr).rstrip()
    say(f"$ ciscopktrewind {' '.join(args)}   [exit {r.returncode}]\n{out}\n")
    return out


def check(name: str, ok: bool) -> None:
    CHECKS.append((name, ok))
    say(f"CHECK {'PASS' if ok else 'FAIL'}: {name}")


def lab_facts() -> dict:
    s = pt_bridge.connect()
    try:
        lab = PTLab(s)
        st = lab.read_lab()
        r1 = dict(st.devices)["R1"].config_text
        sw = dict(st.devices)["SW1"].config_text
        pc = s("var p=ipc.network().getDevice('PC1').getPort('FastEthernet0');"
               "reportResult(JSON.stringify(String(p.getIpAddress())));", 20).strip('"')
        names = [n for n, _ in st.devices] + [o[0] for o in st.others]
        return {
            "r1_gi01_shut": " shutdown\n" in r1.split("interface GigabitEthernet0/1\n")[1].split("!")[0],
            "r1_extra_route": "ip route 0.0.0.0 0.0.0.0 10.0.0.9" in r1,
            "sw1_fa02_desc": "description oops" in sw,
            "pc1_cabled": any("PC1" in (l[0], l[2]) for l in st.links),
            "pc1_ip": pc, "devices": sorted(names), "active": Path(lab.active_file()).name,
        }
    finally:
        s.close()


def student() -> None:
    s = pt_bridge.connect()
    try:
        PTTransport("R1", s).apply([("global", "interface GigabitEthernet0/1"), ("", "shutdown")])
        time.sleep(1.5)
        PTTransport("SW1", s).apply([("global", "interface FastEthernet0/2"), ("", "description oops")])
        time.sleep(1.5)
        PTTransport("R1", s).apply([("global", "ip route 0.0.0.0 0.0.0.0 10.0.0.9")])
        time.sleep(1.5)
        s("var n=ipc.network();n.getDevice('PC1').getPort('FastEthernet0').deleteLink();"
          "n.getDevice('PC1').getPort('FastEthernet0').setIpSubnetMask('10.9.9.9','255.0.0.0');"
          "var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();"
          "n.getDevice(lw.addDevice(8,'PC-PT',700,500)).setName('PC9');reportResult('1');", 30)
    finally:
        s.close()


def main() -> int:
    before = lab_facts()
    say(f"# ciscopktrewind 0.1 proof run, {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n\nLab before: {before}\n")
    cpr("setup")
    cpr("status")

    watch = subprocess.Popen([BIN, "start", "--max-polls", "14"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, env=ENV)
    out: list[str] = []
    reader = threading.Thread(target=lambda: out.extend(watch.stdout), daemon=True)
    reader.start()
    time.sleep(4)
    student()
    watch.wait(timeout=120)
    reader.join(5)
    say("$ ciscopktrewind start\n" + "".join(out))
    broken = lab_facts()
    check("the student's mistakes all landed", broken["r1_gi01_shut"] and broken["sw1_fa02_desc"]
          and broken["r1_extra_route"] and not broken["pc1_cabled"] and "PC9" in broken["devices"])
    text = "".join(out)
    check("start reported every router/switch change and the cable", all(
        k in text for k in ("R1: interface GigabitEthernet0/1: shutdown", "SW1: interface FastEthernet0/2",
                            "R1: ip route 0.0.0.0 0.0.0.0 10.0.0.9", "unplugged", "PC9: added")))

    cpr("history")
    cpr("undo", "--yes")
    check("undo 1 took back the last change (R1 route)", not lab_facts()["r1_extra_route"])
    cpr("undo", "--yes")
    check("undo 2 walked back to SW1's description", not lab_facts()["sw1_fa02_desc"])
    cpr("undo", "--yes")
    f = lab_facts()
    check("undo 3 walked back to R1's shutdown", not f["r1_gi01_shut"])
    check("undo leaves what it can't do (cable, PC1 IP, PC9) for rewind",
          not f["pc1_cabled"] and f["pc1_ip"] == "10.9.9.9" and "PC9" in f["devices"])
    cpr("undo", "--yes")                       # nothing left: must say so plainly

    points = cpr("rewind")                     # lists the save points
    first = [l for l in points.splitlines() if "(at start)" in l]
    number = first[0].split()[0] if first else "1"
    cpr("rewind", number, "--yes")
    after = lab_facts()
    check("rewind brought back PC1's cable", after["pc1_cabled"])
    check("rewind brought back PC1's IP", after["pc1_ip"] == before["pc1_ip"])
    check("rewind removed the added PC9", "PC9" not in after["devices"])
    check("R1 and SW1 still as before", not after["r1_gi01_shut"] and not after["sw1_fa02_desc"]
          and not after["r1_extra_route"])
    check("the student's own lab file was not overwritten", after["active"].startswith(Path(before["active"]).stem + " (rewound"))
    cpr("history")

    # Leave the lab as found.
    s = pt_bridge.connect()
    try:
        PTLab(s).open_file(str(ROOT / "labs" / "test-lab.pkt"))
    finally:
        s.close()
    for p in (ROOT / "labs").glob("*(rewound to*"):
        p.unlink()

    passed = sum(ok for _, ok in CHECKS)
    say(f"\nRESULT: {passed}/{len(CHECKS)} checks passed")
    res = ROOT / "proof" / "results" / f"{datetime.now(timezone.utc):%Y-%m-%d}-v0.1.md"
    res.write_text("\n".join(["```"] + LOG + ["```"]) + "\n")
    say(f"report: {res}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
