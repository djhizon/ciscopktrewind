"""Record a real ciscopktrewind session on Packet Tracer for the README demo.

Runs the actual `ciscopktrewind pt` commands (throwaway snapshot store) while playing a
student who breaks R1 in the middle of `pt watch`. Saves every command, its exact
output and what the student typed to docs/demo/session.json; render_demo.py turns
that into the GIF. Nothing in the demo is invented except the typing animation.

Needs `pip install -e '.[pt]'`, Packet Tracer open with R1, MCP Control Center connected.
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
from ciscopktrewind.transports.pt import PTTransport

BIN = str(Path(sys.executable).with_name("ciscopktrewind"))
ENV = {**os.environ, "CISCOPKTREWIND_HOME": tempfile.mkdtemp() + "/store"}
STUDENT = [  # (prompt shown, line typed), as in the PT CLI tab
    ("R1(config)#", "interface GigabitEthernet0/1"),
    ("R1(config-if)#", "shutdown"),
    ("R1(config-if)#", "exit"),
    ("R1(config)#", "no access-list 101"),
    ("R1(config)#", "access-list 101 permit ip any any"),
]
STUDENT_COMMANDS = [("global", "interface GigabitEthernet0/1"), ("", "shutdown"),
                    ("global", "no access-list 101"), ("global", "access-list 101 permit ip any any")]


def run(args: list[str]) -> dict:
    r = subprocess.run([BIN, *args], capture_output=True, text=True, env=ENV, timeout=180)
    return {"command": "ciscopktrewind " + " ".join(args), "output": (r.stdout + r.stderr).rstrip("\n")}


def main() -> None:
    steps = []
    watch = subprocess.Popen([BIN, "pt", "watch", "R1", "--interval", "1", "--max-polls", "7"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=ENV)
    lines: list[str] = []
    reader = threading.Thread(target=lambda: lines.extend(watch.stdout), daemon=True)
    reader.start()
    time.sleep(3.5)                                   # watch has saved the starting point
    sender = pt_bridge.connect()                      # joins the bridge watch is using
    try:
        statuses = [r.status for r in PTTransport("R1", sender).apply(STUDENT_COMMANDS)]
    finally:
        sender.close()
    assert all(s == 0 for s in statuses), statuses
    watch.wait(timeout=120)
    reader.join(timeout=5)
    steps.append({"command": "ciscopktrewind pt watch R1", "output": "".join(lines).rstrip("\n"),
                  "student": STUDENT})

    start_id = next(l.split()[-1] for l in lines if "starting point" in l)
    steps.append(run(["pt", "history", "R1"]))
    steps.append(run(["pt", "restore", "R1", "--to", start_id[:8], "--yes"]))
    assert "verified" in steps[-1]["output"], steps[-1]["output"]

    out = Path(__file__).with_name("session.json")
    out.write_text(json.dumps({"recorded": time.strftime("%Y-%m-%d %H:%M %Z"),
                               "packet_tracer": "9.0.0", "steps": steps}, indent=2) + "\n")
    for s in steps:
        print(f"$ {s['command']}\n{s['output']}\n")


if __name__ == "__main__":
    main()
