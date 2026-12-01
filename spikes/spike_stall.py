"""Spike S13: when does Packet Tracer stop answering, and for how long?

Polls the whole lab (the watcher's exact read, with console) once a second and
records each call's latency, through four 90-second phases:
  A idle; B a second client types into SW1's console nonstop (like an AI agent or a
  script); C R1 reloads; D heavy output (show running-config / show version, paged).
Prints per phase: calls, median, p95, max, calls over 2 s / 10 s, and no-answers.
Leaves the lab as found (reopens labs/test-lab.pkt). Usage: python spikes/spike_stall.py
"""

import json
import statistics
import threading
import time
from pathlib import Path

from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[1]
PHASE = 90


def main() -> None:
    poll_send = pt_bridge.connect()
    lab = PTLab(poll_send, timeout=60)
    results: dict[str, list] = {}
    stop = threading.Event()

    def poll(label: str) -> None:
        rows = results.setdefault(label, [])
        end = time.time() + PHASE
        while time.time() < end:
            t0 = time.time()
            try:
                lab.read_lab(console=True)
                rows.append(time.time() - t0)
            except Exception:                     # noqa: BLE001 - a no-answer is the data
                rows.append(None)
            time.sleep(max(0, 1 - (time.time() - t0)))

    def other_client(device: str, cmds: list[str]) -> None:
        s = pt_bridge.connect()
        try:
            i = 0
            while not stop.is_set():
                s("var cl=ipc.network().getDevice(%s).getCommandLine();cl.enterCommand(%s);reportResult('1');"
                  % (json.dumps(device), json.dumps(cmds[i % len(cmds)])), 60)
                i += 1
        finally:
            s.close()

    try:
        poll("A idle")
        stop.clear()
        t = threading.Thread(target=other_client, args=("SW1", ["show clock", "show vlan brief", "q", "show interfaces status", "q"]))
        t.start(); poll("B second client typing"); stop.set(); t.join()
        poll_send("var cl=ipc.network().getDevice('R1').getCommandLine();cl.enterChar(30,0);cl.enterCommand('');"
                  "cl.enterCommand('enable');cl.enterCommand('reload');cl.enterCommand('no');cl.enterCommand('');reportResult('1');", 60)
        poll("C R1 reloading")
        stop.clear()
        t = threading.Thread(target=other_client, args=("R1", ["enable", "show running-config", " ", " ", "show version", " ", "q"]))
        t.start(); poll("D heavy output"); stop.set(); t.join()
    finally:
        try:
            lab.open_file(str(ROOT / "labs" / "test-lab.pkt"))
        finally:
            poll_send.close()
    for label, rows in results.items():
        ok = sorted(r for r in rows if r is not None)
        miss = sum(r is None for r in rows)
        print(f"{label:26} calls {len(rows):3}  median {statistics.median(ok)*1000:6.0f} ms  "
              f"p95 {ok[int(len(ok)*0.95)-1]*1000:6.0f} ms  max {max(ok):5.1f} s  "
              f">2s {sum(r > 2 for r in ok):2}  >10s {sum(r > 10 for r in ok):2}  no answer {miss}")


if __name__ == "__main__":
    main()
