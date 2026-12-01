"""Record a real ciscopktrewind session on Packet Tracer for the README demo.

Runs the actual commands (throwaway store) while a scripted student types into R1's
CLI tab in Packet Tracer, exactly as a person would: a typo, then a `shutdown` that
breaks the link. Saves every command, its exact output and what the student typed to
docs/demo/session.json; render_demo.py turns that into the GIF. Nothing in the demo
is invented except the typing animation. Leaves the lab as found (reopens labs/test-lab.pkt).

Needs `pip install -e '.[pt]'`, Packet Tracer with labs/test-lab.pkt open, MCP Control Center connected.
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
STUDENT = [  # (prompt shown, line typed), as in the PT CLI tab
    ("R1>", "enable"),
    ("R1#", "configure terminal"),
    ("R1(config)#", "interface GigabitEthernet0/1"),
    ("R1(config-if)#", "shutdwn"),
    ("R1(config-if)#", "shutdown"),
    ("R1(config-if)#", "end"),
]


def run(args: list[str]) -> dict:
    r = subprocess.run([BIN, *args], capture_output=True, text=True, env=ENV, timeout=180)
    return {"command": "ciscopktrewind " + " ".join(args), "output": (r.stdout + r.stderr).rstrip("\n")}


def console(send, body: str):
    return json.loads(send("var cl=ipc.network().getDevice('R1').getCommandLine();" + body, 60))


def main() -> None:
    send = pt_bridge.connect()
    try:                                              # R1's CLI tab at R1>, like a fresh student
        console(send, "cl.enterChar(30,0);cl.enterCommand('');"
                      "if(String(cl.getPrompt()).indexOf('(config')>=0){cl.enterCommand('end');}"
                      "if(/#\\s*$/.test(String(cl.getPrompt()))){cl.enterCommand('disable');}reportResult('1');")
    finally:
        send.close()
    steps = []
    watch = subprocess.Popen([BIN, "start", "--interval", "1", "--max-polls", "14"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=ENV)
    lines: list[str] = []
    reader = threading.Thread(target=lambda: lines.extend(watch.stdout), daemon=True)
    reader.start()
    time.sleep(6)                                     # starting point and first save point taken
    send = pt_bridge.connect()
    try:
        for _, typed in STUDENT:
            console(send, "cl.enterCommand(%s);reportResult('1');" % json.dumps(typed))
            time.sleep(0.8)
    finally:
        send.close()
    watch.wait(timeout=120)
    reader.join(timeout=5)
    steps.append({"command": "ciscopktrewind start", "output": "".join(lines).rstrip("\n"),
                  "student": STUDENT})
    assert any('(you typed' in l and "shutdown" in l for l in lines), lines

    steps.append(run(["log", "R1", "-n", "8"]))
    steps.append(run(["undo", "--yes"]))
    assert "(checked)" in steps[-1]["output"], steps[-1]["output"]

    send = pt_bridge.connect()                        # leave the lab as found
    try:
        PTLab(send).open_file(str(ROOT / "labs" / "test-lab.pkt"))
    finally:
        send.close()

    out = Path(__file__).with_name("session.json")
    out.write_text(json.dumps({"recorded": time.strftime("%Y-%m-%d %H:%M %Z"),
                               "packet_tracer": "9.0.0", "steps": steps}, indent=2) + "\n")
    for s in steps:
        print(f"$ {s['command']}\n{s['output']}\n")


if __name__ == "__main__":
    main()
