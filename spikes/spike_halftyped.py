"""Spike 2b: does a restore break a half-typed console line? Can it avoid %SYS-5-CONFIG_I?

The "student" types into R1's console line (con0, the CLI tab's line) one character
at a time with enterChar, stops mid-command, and a restore runs through the device
API. After a pause (IOS logs CONFIG_I asynchronously) we read what appeared in the
console, then the student finishes the line and presses Enter. Restore variants:
  with_end - the restore ends with `end` (the spike-2 run printed CONFIG_I)
  no_end   - the restore leaves the API context without `end`
Pass: the finished line lands on Gi0/0, the prompt is unchanged, the restore's
change is applied and undone, and ideally nothing is printed into the console.
"""

import json
import time

from pt_send import send

DEVICE = "R1"
PROBE = "ip route 198.51.100.0 255.255.255.0 10.0.0.2"
HEAD = (f"var d=ipc.network().getDevice({json.dumps(DEVICE)});var cl=d.getCommandLine();"
        "function typeChars(s){for(var i=0;i<s.length;i++){cl.enterChar(s.charCodeAt(i),0);}}")


def js(body: str):
    raw = send(HEAD + body, 30)
    if raw is None or raw.startswith("PT_ERROR"):
        raise RuntimeError(raw)
    return json.loads(raw)


def reset_console() -> str:
    """Bring con0 to a clean R1# (answers the setup dialog, clears 'Press RETURN')."""
    # Ctrl+Shift+6 first: an unknown word typed at R1# is taken as a host to
    # telnet to, and the console ignores everything until that is aborted.
    return js(
        "cl.enterChar(30,0);cl.enterChar(30,0);"
        "for(var k=0;k<3;k++){var p=String(cl.getPrompt());"
        "if(p.indexOf('[yes/no]')>=0){cl.enterCommand('no');}else{cl.enterCommand('');}}"
        # `end` only inside config mode: at R1# it is an unknown word -> name lookup hang.
        "if(String(cl.getPrompt()).indexOf('(config')>=0){cl.enterCommand('end');}"
        "if(/>\\s*$/.test(String(cl.getPrompt()))){cl.enterCommand('enable');}"
        "reportResult(JSON.stringify(String(cl.getPrompt())));"
    )


def trial(with_end: bool) -> dict:
    r = {"reset_prompt": reset_console()}
    r.update(js(
        "cl.enterCommand('configure terminal');cl.enterCommand('interface GigabitEthernet0/0');"
        "cl.enterCommand('no description');typeChars('description half');"
        "reportResult(JSON.stringify({prompt_before:String(cl.getPrompt()),base:String(cl.getOutput()).length}));"
    ))
    p = json.dumps(PROBE)
    r.update(js(
        f"var s1=d.enterCommand({p},'global').first;"
        f"var mid=String(d.enterCommand('show running-config','enable').second).indexOf({p})>=0;"
        f"var s2=d.enterCommand('no '+{p},'global').first;"
        + ("d.enterCommand('end','');" if with_end else "")
        + "reportResult(JSON.stringify({api_statuses:[s1,s2],probe_was_applied:mid}));"
    ))
    time.sleep(3)
    r.update(js(
        f"reportResult(JSON.stringify({{printed:String(cl.getOutput()).substring({r['base']}),"
        "prompt_after_restore:String(cl.getPrompt())}));"
    ))
    r.update(js(
        "typeChars(' typed-ok');cl.enterChar(13,0);"
        "var run=String(d.enterCommand('show running-config','enable').second);"
        "var m=run.match(/interface GigabitEthernet0\\/0\\n([\\s\\S]*?)\\n!/);"
        f"reportResult(JSON.stringify({{g00:m?m[1]:'(not found)',probe_left:run.indexOf({p})>=0,"
        "prompt_end:String(cl.getPrompt())}));"
    ))
    js("if(String(cl.getPrompt()).indexOf('(config-if')>=0){cl.enterCommand('no description');}"
       "if(String(cl.getPrompt()).indexOf('(config')>=0){cl.enterCommand('end');}"
       "reportResult('\"ok\"');")
    return r


if __name__ == "__main__":
    for with_end in (False, True):
        r = trial(with_end)
        printed = r["printed"].replace("description half", "").strip()
        print(f"=== restore {'WITH' if with_end else 'WITHOUT'} end   (console reset to {r['reset_prompt']!r})")
        print(f"  half-typed line landed on Gi0/0: {'description half typed-ok' in r['g00']}")
        print(f"  prompt: {r['prompt_before']!r} -> {r['prompt_after_restore']!r} -> {r['prompt_end']!r}")
        print(f"  restore applied then undone:     {r['probe_was_applied'] and not r['probe_left']} (statuses {r['api_statuses']})")
        print(f"  printed into console after 3 s:  {printed!r}")
        print(f"  Gi0/0 block: {r['g00']!r}\n")
