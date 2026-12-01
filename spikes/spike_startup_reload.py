"""Spike S6: can we see write memory, erase startup-config and reload, safely?

On R1, through its console (as a student would type):
  1. write memory        -> startup-config should then equal running-config;
  2. erase startup-config -> startup should read "not present";
  3. write memory again  -> R1's saved config restored;
  4. reload              -> uptime must drop; while it boots we read every 0.5 s and
     record whether a read fails, returns a full config, or returns a PARTIAL one
     (which would otherwise be snapshotted as a real state).
Usage: python spikes/spike_startup_reload.py
"""

import json
import time

from ciscopktrewind.normalize import canonical
from ciscopktrewind.parse import parse
from ciscopktrewind.plan import diff_is_empty
from ciscopktrewind.transports import pt_bridge

READ = """
var d = ipc.network().getDevice('R1'), o = {};
try { o.booting = (typeof d.isBooting === 'function') ? d.isBooting() : null; } catch (e) { o.booting = 'ERR'; }
try { o.up = d.getUpTime(); } catch (e) { o.up = null; }
try { var r = d.enterCommand('show running-config', 'enable'); o.run = String(r.second); o.status = r.first; } catch (e) { o.run = 'ERR ' + e; }
try { o.startup = String(d.enterCommand('show startup-config', 'enable').second); } catch (e) { o.startup = 'ERR ' + e; }
try { o.prompt = String(d.getCommandLine().getPrompt()); } catch (e) { o.prompt = 'ERR'; }
reportResult(JSON.stringify(o));
"""


def main() -> None:
    send = pt_bridge.connect()
    read = lambda: json.loads(send(READ, 30))
    def con(cmds):
        """Type lines into R1's console; return what the console printed."""
        raw = send("var cl=ipc.network().getDevice('R1').getCommandLine();var b=String(cl.getOutput()).length;"
                   "var k=%s;for(var i=0;i<k.length;i++){cl.enterCommand(k[i]);}"
                   "reportResult(JSON.stringify(String(cl.getOutput()).substring(b)+' <prompt:'+cl.getPrompt()+'>'));"
                   % json.dumps(cmds), 60)
        return json.loads(raw)
    try:
        print("console:", repr(con(["", "enable"])[-60:]))
        base = read()
        print(f"start: uptime {base['up']}, prompt {base['prompt']!r}, startup present: {'not present' not in base['startup']}")

        print("   typed write memory ->", repr(con(["write memory"])[-80:]))
        s = read()
        print("1. write memory: startup == running?",
              diff_is_empty(s["startup"], s["run"]))

        print("   typed erase startup-config ->", repr(con(["erase startup-config"])[-120:]))
        print("   answered the prompt ->", repr(con([""])[-80:]))
        s = read()
        print("2. erase startup-config: startup now:", repr(s["startup"].strip()[:40]))

        print("   typed write memory ->", repr(con(["write memory"])[-60:]))
        s = read()
        print("3. write memory again: startup == running?", diff_is_empty(s["startup"], s["run"]))

        good = s["run"]
        print("   typed reload ->", repr(con(["reload"])[-120:]))
        print("   answered the prompt ->", repr(con([""])[-80:]))
        t0, seen = time.time(), []
        while time.time() - t0 < 180:
            try:
                r = read()
            except Exception as exc:                          # noqa: BLE001
                seen.append(("read failed", type(exc).__name__))
                time.sleep(0.5)
                continue
            full = "hostname" in r["run"] and diff_is_empty(r["run"], good)
            kind = "full" if full else ("empty" if len(parse(r["run"]).nodes) < 3 else "PARTIAL")
            seen.append((round(time.time() - t0, 1), r["up"], r["booting"], kind, len(canonical(r["run"]))))
            if full and r["up"] is not None and base["up"] is not None and r["up"] < base["up"] and len(seen) > 3:
                break
            time.sleep(0.5)
        print("4. reload, reads while it boots (seconds, uptime, booting, config):")
        for row in seen[:6] + (["..."] if len(seen) > 12 else []) + seen[-6:]:
            print("   ", row)
        kinds = [row[3] for row in seen if isinstance(row, tuple) and len(row) > 3]
        print(f"   uptime dropped: {seen[-1][1] < base['up'] if isinstance(seen[-1][1], (int, float)) else '?'}; "
              f"partial configs seen: {kinds.count('PARTIAL')}; empty: {kinds.count('empty')}; full: {kinds.count('full')}")
        print("   back to the good config:", diff_is_empty(read()["run"], good))
    finally:
        send.close()


if __name__ == "__main__":
    main()
