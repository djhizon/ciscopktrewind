"""Spike 4: what can PT's console buffer tell us, for a CLI session log?

Measures, on R1 (2911) and SW1 (2960), through the real bridge:
  A. what getOutput() contains: prompts, typed commands, responses, errors;
  B. whether a read is passive (length unchanged by reading);
  C. the buffer's size limit and how it trims (keep growing the output);
  D. how `--More--` paging shows up for long output;
  E. what a typo, an unknown word (name lookup) and Ctrl+Shift+6 look like;
  F. how to notice `write memory`, `erase startup-config` and `reload` cheaply
     (startup-config text, getUpTime) without touching the console.
The "student" types through getCommandLine().enterCommand, the CLI tab's own line.
Leaves R1's config as it found it. Usage: python spikes/spike_console_buffer.py
"""

import json

from ciscopktrewind.transports import pt_bridge

DEV = "R1"


def js(send, body: str, timeout: float = 30):
    raw = send(f"var d=ipc.network().getDevice({json.dumps(DEV)});var cl=d.getCommandLine();" + body, timeout)
    if raw is None or raw.startswith("PT_ERROR"):
        raise RuntimeError(raw)
    return json.loads(raw)


def main() -> None:
    send = pt_bridge.connect()
    try:
        info = js(send, "reportResult(JSON.stringify({len:String(cl.getOutput()).length,"
                        "prompt:String(cl.getPrompt()),uptime:(d.getUpTime?d.getUpTime():null),"
                        "methods:Object.getOwnPropertyNames(Object.getPrototypeOf(cl)).slice(0,60)}));")
        print("A0. console now:", {k: info[k] for k in ("len", "prompt", "uptime")})
        print("    command-line methods:", info["methods"])

        # Bring the console to a clean privileged prompt (Ctrl+Shift+6 first, see spike 2).
        js(send, "cl.enterChar(30,0);cl.enterCommand('');"
                 "if(String(cl.getPrompt()).indexOf('[yes/no]')>=0){cl.enterCommand('no');}"
                 "if(String(cl.getPrompt()).indexOf('(config')>=0){cl.enterCommand('end');}"
                 "if(/>\\s*$/.test(String(cl.getPrompt()))){cl.enterCommand('enable');}"
                 "reportResult(JSON.stringify(1));")

        # A + E: typed commands, responses, a typo, an unknown word, Ctrl+Shift+6.
        a = js(send, "var b=String(cl.getOutput()).length;"
                     "cl.enterCommand('configure terminal');cl.enterCommand('interface GigabitEthernet0/2');"
                     "cl.enterCommand('descriptoin typo here');cl.enterCommand('exit');cl.enterCommand('end');"
                     "cl.enterCommand('shwo ip int brief');cl.enterChar(30,0);"
                     "var o=String(cl.getOutput());"
                     "reportResult(JSON.stringify({delta:o.substring(b),len:o.length}));")
        print("\nA/E. what the CLI tab shows for typed lines, a typo and an unknown word:")
        print("    " + a["delta"].replace("\n", "\n    "))

        # B: is reading passive?
        b = js(send, "var l1=String(cl.getOutput()).length;var l2=String(cl.getOutput()).length;"
                     "reportResult(JSON.stringify([l1,l2]));")
        print("\nB. two reads, lengths:", b, "(equal = passive)")

        # D: paging on long output.
        d = js(send, "var b=String(cl.getOutput()).length;cl.enterCommand('show running-config');"
                     "var o=String(cl.getOutput()).substring(b);var p=String(cl.getPrompt());"
                     "cl.enterChar(113,0);"            # 'q' quits the pager
                     "reportResult(JSON.stringify({more:o.indexOf('--More--')>=0,prompt:p,head:o.slice(0,120),tail:o.slice(-80)}));")
        print("\nD. show running-config in the console: '--More--' present:", d["more"], "| prompt while paged:", repr(d["prompt"]))
        print("    tail:", repr(d["tail"]))

        # C: the size limit. Grow the output and watch the length.
        c = js(send, "var ls=[];for(var i=0;i<40;i++){cl.enterCommand('show version');cl.enterChar(32,0);cl.enterChar(32,0);cl.enterChar(113,0);"
                     "ls.push(String(cl.getOutput()).length);}"
                     "var o=String(cl.getOutput());reportResult(JSON.stringify({lens:ls,head:o.slice(0,80)}));", 120)
        lens = c["lens"]
        print("\nC. buffer length after each of 40 `show version`s:", lens[:5], "...", lens[-5:])
        print("    max seen:", max(lens), "| ever shrank:", any(y < x for x, y in zip(lens, lens[1:])))
        print("    buffer now starts with:", repr(c["head"]))

        # F: startup-config and uptime, read without the console.
        f = js(send, "var s1=String(d.enterCommand('show startup-config','enable').second).length;"
                     "var up=(d.getUpTime?d.getUpTime():null);"
                     "reportResult(JSON.stringify({startup_len:s1,uptime:up,"
                     "has_getStartupFile:typeof d.getStartupFile==='function'}));")
        print("\nF. startup-config length:", f["startup_len"], "| uptime:", f["uptime"],
              "| getStartupFile():", f["has_getStartupFile"])
    finally:
        send.close()


if __name__ == "__main__":
    main()
