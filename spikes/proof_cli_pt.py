"""Proof run: the installed `ciscopktrewind pt ...` commands against real Packet Tracer,
using an already-running bridge (the spike bridge stands in for Mats2208's MCP).

snapshot -> watch (a "student" breaks R1 mid-watch) -> history -> restore --yes.
Throwaway store via CISCOPKTREWIND_HOME. Needs pt_bridge_server.py running.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from pt_send import send

BIN = str(Path(sys.executable).with_name("ciscopktrewind"))
ENV = {**os.environ, "CISCOPKTREWIND_HOME": tempfile.mkdtemp() + "/store"}


def ior(*args: str) -> str:
    r = subprocess.run([BIN, *args], capture_output=True, text=True, env=ENV, timeout=180)
    out = (r.stdout + r.stderr).strip()
    print(f"$ ciscopktrewind {' '.join(args)}   [exit {r.returncode}]\n{out}\n")
    return out


def student_types(lines):
    pairs = [["" if l[:1].isspace() else "global", l.strip()] for l in lines]
    js = ("var d=ipc.network().getDevice('R1');var o=[];var L=" + json.dumps(pairs) + ";"
          "for(var i=0;i<L.length;i++){o.push(d.enterCommand(L[i][1],L[i][0]).first);}"
          "reportResult(JSON.stringify(o));")
    return json.loads(send(js, 30))


if __name__ == "__main__":
    good = ior("pt", "snapshot", "R1").split()[1]

    watch = subprocess.Popen([BIN, "pt", "watch", "R1", "--interval", "1", "--max-polls", "8"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=ENV)
    time.sleep(3)
    print("student types:", student_types(["interface GigabitEthernet0/1", " shutdown",
                                           "no access-list 101", "access-list 101 permit ip any any"]))
    out, _ = watch.communicate(timeout=120)
    print(f"$ ciscopktrewind pt watch R1 --interval 1   [exit {watch.returncode}]\n{out.strip()}\n")

    ior("pt", "history", "R1")
    ior("pt", "restore", "R1", "--to", good[:8], "--dry-run")
    ior("pt", "restore", "R1", "--to", good[:8], "--yes")
