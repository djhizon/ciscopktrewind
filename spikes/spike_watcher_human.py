"""Spike 2: does polling + a restore disturb a human typing in R1's CLI tab?

While a person types in Packet Tracer's CLI tab, this polls running-config once a
second (what the watcher will do), prints every change it detects, and halfway
through makes and undoes one change through the API (what a restore will do).
The human reports whether anything odd happened in their console.

Needs pt_bridge_server.py running and R1 in the lab.
"""

import json
import time

from pt_send import send

DEVICE = "R1"
POLLS = 120
WRITE_AT = 60
PROBE = "ip route 198.51.100.0 255.255.255.0 10.0.0.2"


def call(js: str) -> str:
    raw = send(js, 15)
    if raw is None or raw.startswith("PT_ERROR"):
        raise RuntimeError(f"PT call failed: {raw}")
    return raw


def running() -> list[str]:
    js = (
        f"var d=ipc.network().getDevice({json.dumps(DEVICE)});"
        "reportResult(JSON.stringify(String(d.enterCommand('show running-config','enable').second)));"
    )
    text = json.loads(call(js))
    return [l.rstrip() for l in text.replace("\r", "").split("\n")
            if l.strip() and l.strip() != "!" and not l.startswith(("Building", "Current configuration"))]


def console_prompt() -> str:
    js = (f"var d=ipc.network().getDevice({json.dumps(DEVICE)});"
          "reportResult(JSON.stringify(String(d.getCommandLine().getPrompt())));")
    return json.loads(call(js))


def api_lines(lines: list[str]) -> list[int]:
    items = [[l.strip(), "" if l[:1].isspace() else "global"] for l in lines]
    js = (f"var d=ipc.network().getDevice({json.dumps(DEVICE)});var o=[];var L={json.dumps(items)};"
          "for(var i=0;i<L.length;i++){o.push(d.enterCommand(L[i][0],L[i][1]).first);}"
          "d.enterCommand('end','');reportResult(JSON.stringify(o));")
    return json.loads(call(js))


if __name__ == "__main__":
    print("Start typing in R1's CLI tab now. Polling for", POLLS, "seconds...\n", flush=True)
    prev = running()
    changes = 0
    for i in range(1, POLLS + 1):
        t0 = time.time()
        if i == WRITE_AT:
            p_before = console_prompt()
            add = api_lines([PROBE])
            rem = api_lines(["no " + PROBE])
            p_after = console_prompt()
            print(f"[poll {i}] API write+undo statuses {add}+{rem}; your prompt before={p_before!r} after={p_after!r}", flush=True)
        cur = running()
        if cur != prev:
            changes += 1
            added = [l for l in cur if l not in prev]
            removed = [l for l in prev if l not in cur]
            print(f"[poll {i}] change detected  + {added}  - {removed}", flush=True)
            prev = cur
        time.sleep(max(0.0, 1.0 - (time.time() - t0)))
    print(f"\nDone: {POLLS} polls, {changes} change(s) detected. Final console prompt: {console_prompt()!r}", flush=True)
