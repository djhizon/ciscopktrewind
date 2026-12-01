"""Spikes S5 + S7: is the console buffer safe to log from, and cheap enough?

S5 live typing: a "student" types 200 mixed keystrokes into R1's console (characters,
  backspace, Tab, `?`, Enter, a `--More--` page then space/q). After every burst we read
  getOutput() and check that the COMPLETED part (up to the last newline) only ever grows
  at the end, or is trimmed from the front: never rewritten in the middle.
S7 cost + trimming: 300 polls reading running-config + console text + prompt + uptime
  for R1 and SW1 in one call (p95 must be < 100 ms); then overflow the buffer while
  polling and check the stitched log contains every typed command once, in order.
Usage: python spikes/spike_console_live.py
"""

import json
import random
import statistics
import time

from ciscopktrewind.transports import pt_bridge

READ = r"""
var out = [];
%(devs)s.forEach(function(n){ var d = ipc.network().getDevice(n), cl = d.getCommandLine();
  out.push({n: n, run: String(d.enterCommand('show running-config','enable').second).length,
            con: String(cl.getOutput()), prompt: String(cl.getPrompt()), up: d.getUpTime()}); });
reportResult(JSON.stringify(out));
"""


def committed(text: str) -> str:
    return text[: text.rfind("\n") + 1]


def stitch(prev: str, cur: str) -> tuple[str, str]:
    """New committed text and a status: 'append', 'trim' (overlap found) or 'gap'."""
    if cur.startswith(prev):
        return cur[len(prev):], "append"
    seed = cur[:64]
    for t in range(len(prev)):
        if prev.startswith(seed, t) and cur.startswith(prev[t:]):
            return cur[len(prev) - t:], "trim"
    return cur, "gap"


def main() -> None:
    send = pt_bridge.connect()
    con = lambda js, t=30: json.loads(send("var d=ipc.network().getDevice('R1');var cl=d.getCommandLine();" + js, t))
    try:
        # clean prompt
        con("cl.enterChar(30,0);cl.enterCommand('');if(String(cl.getPrompt()).indexOf('(config')>=0){cl.enterCommand('end');}"
            "if(/>\\s*$/.test(String(cl.getPrompt()))){cl.enterCommand('enable');}reportResult('1');")

        # --- S5 -------------------------------------------------------------------
        rng = random.Random(5)
        words = ["show ip int brief", "conf t", "interface g0/2", "descr test", "exit", "end", "show run", "sh ver"]
        prev = committed(con("reportResult(JSON.stringify(String(cl.getOutput())));"))
        violations, reads, keys = 0, 0, 0
        while keys < 200:
            burst = []
            w = rng.choice(words)
            for ch in w:
                burst.append(ord(ch))
                if rng.random() < 0.1:
                    burst += [ord("x"), 8]                     # typo + backspace
            if rng.random() < 0.15:
                burst.append(9)                                 # Tab
            if rng.random() < 0.1:
                burst.append(ord("?"))
            burst.append(13)                                    # Enter
            if w in ("show run", "sh ver"):
                burst += [32, ord("q")]                         # one more page, then quit the pager
            keys += len(burst)
            cur = con("var k=%s;for(var i=0;i<k.length;i++){cl.enterChar(k[i],0);}"
                      "reportResult(JSON.stringify(String(cl.getOutput())));" % json.dumps(burst))
            cur_c = committed(cur)
            reads += 1
            _, how = stitch(prev, cur_c)
            if how == "gap":
                violations += 1
            prev = cur_c
        print(f"S5: {keys} keystrokes, {reads} reads, committed text rewritten or lost: {violations} time(s)")
        con("cl.enterChar(30,0);cl.enterCommand('');if(String(cl.getPrompt()).indexOf('(config')>=0){cl.enterCommand('end');}reportResult('1');")

        # --- S7 cost ----------------------------------------------------------------
        js = READ % {"devs": json.dumps(["R1", "SW1"])}
        times = []
        for _ in range(300):
            t0 = time.time()
            raw = send(js, 30)
            times.append((time.time() - t0) * 1000)
        times.sort()
        size = len(raw) / 1024
        print(f"S7 cost: 300 polls of R1+SW1 (config + console + prompt + uptime): reply {size:.1f} KB, "
              f"median {statistics.median(times):.0f} ms, p95 {times[284]:.0f} ms")

        # --- S7 trimming: overflow the buffer while polling, then check the stitched log
        typed = [f"show clock ! marker-{i:03d}" for i in range(60)]
        log, prev, statuses = "", committed(con("reportResult(JSON.stringify(String(cl.getOutput())));")), []
        for i, cmd in enumerate(typed):
            cur = committed(con("cl.enterCommand(%s);cl.enterCommand('show version');cl.enterChar(32,0);cl.enterChar(113,0);"
                                "reportResult(JSON.stringify(String(cl.getOutput())));" % json.dumps(cmd)))
            new, how = stitch(prev, cur)
            statuses.append(how)
            log += new
            prev = cur
        found = [m for m in (f"marker-{i:03d}" for i in range(60)) if m in log]
        dupes = [m for m in found if log.count(m) > 1]
        print(f"S7 trimming: polls {statuses.count('append')} append / {statuses.count('trim')} trimmed / "
              f"{statuses.count('gap')} gap; markers found {len(found)}/60, duplicated {len(dupes)}")
    finally:
        send.close()


if __name__ == "__main__":
    main()
