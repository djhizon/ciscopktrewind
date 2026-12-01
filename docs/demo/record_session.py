"""Record a real ciscopktrewind 0.3 session on Packet Tracer for the README demo.

Runs the actual commands (throwaway store) while a scripted student does what students do in
Packet Tracer's GUI: changes PC1's IP address in Desktop > IP Configuration and unplugs PC1's
cable. `start` names both changes; `undo` puts the cable back, `undo` again restores the IP,
each checked; `history` shows it all. Saves every command, its exact output and the student's
actions to docs/demo/session.json; render_demo.py turns that into the GIF. Nothing in the demo
is invented except the typing animation. Leaves the lab as found (reopens labs/test-lab.pkt).

Needs `pip install -e .`, Packet Tracer with labs/test-lab.pkt open, MCP Control Center connected.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[2]
BIN = str(Path(sys.executable).with_name("ciscopktrewind"))
ENV = {**os.environ, "CISCOPKTREWIND_HOME": tempfile.mkdtemp() + "/store"}
STUDENT = [  # (where, what), as the student does it in the GUI
    ("PC1 > IP Configuration:", "10.9.9.9"),
    ("PC1 cable:", "unplugged"),
]
CAPTIONS = {
    "ciscopktrewind start": "1  Start watching the lab",
    "ciscopktrewind undo": "3  Undo, one change at a time",
    "ciscopktrewind history": "4  Everything is in the history",
}


def run(args: list[str]) -> dict:
    r = subprocess.run([BIN, *args], capture_output=True, text=True, env=ENV, timeout=180)
    return {"command": "ciscopktrewind " + " ".join(args), "output": (r.stdout + r.stderr).rstrip("\n")}


def main() -> None:
    steps = []
    watch = subprocess.Popen([BIN, "start", "--interval", "1"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=ENV)
    lines: list[str] = []
    reader = threading.Thread(target=lambda: lines.extend(watch.stdout), daemon=True)
    reader.start()
    time.sleep(6)
    send = pt_bridge.connect()
    try:
        send.request("var p=ipc.network().getDevice('PC1').getPort('FastEthernet0');"
                     "p.setIpSubnetMask('10.9.9.9','255.255.255.0');reportResult('1');", 20)
        time.sleep(2.5)
        send.request("ipc.network().getDevice('PC1').getPort('FastEthernet0').deleteLink();reportResult('1');", 20)
    finally:
        send.close()
    time.sleep(4)                                     # the watcher reports both changes
    shown = list(lines)                               # the start step shows what it printed so far
    steps.append({"command": "ciscopktrewind start", "output": "".join(shown).rstrip("\n"), "student": STUDENT})
    text = "".join(shown)
    assert "unplugged" in text and "10.9.9.9" in text, text

    # `start` keeps watching (as a student leaves it) while undo and history run in another window.
    steps.append(run(["undo", "--yes"]))
    time.sleep(2)
    steps.append(run(["undo", "--yes"]))
    assert all("checked" in s["output"] for s in steps[1:]), [s["output"] for s in steps[1:]]
    time.sleep(2)
    steps.append(run(["history", "-n", "6"]))
    watch.terminate()
    watch.wait(timeout=30)

    send = pt_bridge.connect()
    try:
        PTLab(send).open_file(str(ROOT / "labs" / "test-lab.pkt"))
    finally:
        send.close()

    out = Path(__file__).with_name("session.json")
    out.write_text(json.dumps({"recorded": time.strftime("%Y-%m-%d %H:%M %Z"), "packet_tracer": "9.0.0",
                               "captions": CAPTIONS, "inset_title": "Meanwhile, in Packet Tracer:",
                               "student_caption": "2  Meanwhile, a student changes PC1 and unplugs its cable",
                               "after_caption": "2  ...both saved within a second",
                               "steps": steps}, indent=2) + "\n")
    for s in steps:
        print(f"$ {s['command']}\n{s['output']}\n")


if __name__ == "__main__":
    main()
