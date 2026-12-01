"""Spike 2: a real person types in R1's console while we poll and restore through the API.

Questions:
  1. Do 50 polls of `show running-config` (enable mode, via the API) disturb the console?
  2. Does one API "restore" (sub-mode lines + `end`) move the person out of their sub-mode,
     print into their console, or make their next typed line land somewhere else?
  3. Do polls stay reliable (no timeouts, no PT errors) while someone is typing?

The console side is checked by eye/screenshot during the run; this script logs the API side.
Needs pt_bridge_server.py running and R1. Usage: python spike_live_console.py [polls] [interval] [restore_at]
"""

import hashlib
import json
import sys
import time

from pt_send import send

DEVICE = "R1"
RESTORE = [["interface GigabitEthernet0/1", "global"], ["description RESTORED-BY-API", ""]]


def js_str(v) -> str:
    return json.dumps(v, ensure_ascii=True)


def call(js: str) -> tuple[str | None, float]:
    t0 = time.monotonic()
    try:
        raw = send(js, 20)
    except Exception as e:  # noqa: BLE001 - a spike logs every failure kind
        raw = f"PT_ERROR: {type(e).__name__}: {e}"
    return raw, time.monotonic() - t0


POLL_JS = (
    f"var d=ipc.network().getDevice({js_str(DEVICE)});"
    "var p='';try{p=String(d.getCommandLine().getPrompt());}catch(e){p='n/a';}"
    "var c=String(d.enterCommand('show running-config','enable').second);"
    "reportResult(JSON.stringify({prompt:p,cfg:c}));"
)

RESTORE_JS = (
    f"var d=ipc.network().getDevice({js_str(DEVICE)});var out=[];var L={js_str(RESTORE)};"
    "for(var i=0;i<L.length;i++){var r=d.enterCommand(L[i][0],L[i][1]);out.push([L[i][0],r.first]);}"
    "d.enterCommand('end','');reportResult(JSON.stringify(out));"
)


def digest(cfg: str) -> str:
    lines = [l.rstrip() for l in cfg.replace("\r", "").split("\n")
             if l.strip() and l.strip() not in ("!", "end")
             and not l.startswith(("Building configuration", "Current configuration"))]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:12]


def interface_block(cfg: str, name: str) -> list[str]:
    lines = cfg.replace("\r", "").split("\n")
    out, inside = [], False
    for l in lines:
        if l.startswith("interface "):
            inside = l == f"interface {name}"
        elif not l.startswith(" "):
            inside = False
        if inside:
            out.append(l.rstrip())
    return out


if __name__ == "__main__":
    polls = int(sys.argv[1]) if len(sys.argv) > 1 else 50
    interval = float(sys.argv[2]) if len(sys.argv) > 2 else 0.6
    restore_at = int(sys.argv[3]) if len(sys.argv) > 3 else 25

    failures, last, start = 0, None, time.monotonic()
    for i in range(1, polls + 1):
        if i == restore_at:
            raw, dt = call(RESTORE_JS)
            print(f"[{time.monotonic()-start:6.1f}s] RESTORE {dt*1000:.0f}ms -> {raw}", flush=True)
        raw, dt = call(POLL_JS)
        stamp = f"[{time.monotonic()-start:6.1f}s] poll {i:2d} {dt*1000:5.0f}ms"
        if raw is None or raw.startswith("PT_ERROR"):
            failures += 1
            print(f"{stamp} FAIL {raw}", flush=True)
        else:
            r = json.loads(raw)
            h = digest(r["cfg"])
            note = "" if h == last else "  <-- config changed"
            print(f"{stamp} prompt={r['prompt']!r} cfg={h}{note}", flush=True)
            last, final = h, r["cfg"]
        time.sleep(interval)

    print(f"\npolls={polls} failures={failures}")
    for name in ("GigabitEthernet0/0", "GigabitEthernet0/1"):
        print("\n".join(interface_block(final, name)))
