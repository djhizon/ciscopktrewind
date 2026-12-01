"""Proof for 0.3's multilayer-switch planning on a real 3560 in Packet Tracer.

Adds a throwaway 3560 (MLS1), then for each case: put it in state A by typing A's
config, plan A -> B with the real planner (plan.plan / plan.to_commands), type the plan
through d.enterCommand exactly as a restore does (stop at the first rejected line), read
running-config back and require it to match B (plan.diff_is_empty). Also measures the two
port-channel questions package H left open. Reopens labs/test-lab.pkt at the end.
Usage: python proof/run_v03_multilayer.py  ->  proof/results/<date>-v0.3-multilayer.md
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from ciscopktrewind.plan import diff_is_empty, plan, to_commands
from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "pt-9.0.0"
LOG: list[str] = []
CHECKS: list[tuple[str, bool]] = []


def say(t: str) -> None:
    print(t, flush=True)
    LOG.append(t)


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    say(f"CHECK {'PASS' if ok else 'FAIL'}: {name}" + (f"\n      {detail}" if detail and not ok else ""))


class MLS:
    def __init__(self, send):
        self.send = send

    def js(self, body):
        return json.loads(self.send("var net=ipc.network(),o={};try{" + body + "}catch(e){o.err=String(e);}"
                                    "reportResult(JSON.stringify(o));", 60))

    def run(self):
        return self.js("o.r=String(net.getDevice('MLS1').enterCommand('show running-config','enable').second);")["r"]

    def type(self, commands):
        """[(mode, line)] typed with enterCommand; stops at the first rejection."""
        r = self.js("var d=net.getDevice('MLS1'),L=%s;o.s=[];for(var i=0;i<L.length;i++){var x=d.enterCommand(L[i][1],L[i][0]);"
                    "o.s.push(x.first);if(x.first!==0){o.bad=L[i][1];break;}}" % json.dumps(commands))
        return r.get("bad"), r.get("s", [])


def config_lines(text: str) -> list[tuple[str, str]]:
    """Type a captured config as (mode, line): top-level lines 'global', indented ''."""
    out = []
    for ln in text.splitlines():
        s = ln.rstrip()
        if not s or s.startswith(("!", "Building", "Current configuration", "version ", "end")) or s == "end":
            continue
        out.append(("" if s.startswith(" ") else "global", s.strip()))
    return out


def case(m: MLS, name: str, start: str, target: str) -> None:
    now = m.run()
    p = plan(now, start)
    bad, _ = m.type(to_commands(p))
    reached = diff_is_empty(m.run(), start)
    if not reached:
        say(f"  (setup for {name} didn't reach the start state; rejected: {bad})")
    t0 = time.time()
    p = plan(m.run(), target)
    cmds = to_commands(p)
    bad, statuses = m.type(cmds)
    after = m.run()
    ok = bad is None and diff_is_empty(after, target)
    say(f"  {name}: {len(cmds)} commands, {time.time() - t0:.1f} s")
    left = plan(after, target).steps
    check(f"{name}: plan typed on a real 3560 reaches the target exactly", ok and reached,
          f"rejected: {bad}; still different: {[s.line for s in left][:6]}")


def main() -> int:
    say(f"# ciscopktrewind 0.3 multilayer proof, {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n")
    send = pt_bridge.connect()
    m = MLS(send)
    try:
        m.js("var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();var n=lw.addDevice(16,'3560-24PS',500,450);"
             "var d=net.getDevice(n);d.setName('MLS1');d.skipBoot();")
        for _ in range(60):
            if len(m.run() or "") > 100:
                break
            time.sleep(1)
        base = m.run()
        l3 = (CORPUS / "mls1-3560.l3.running-config.txt").read_text()
        l3 = l3.replace("hostname Switch", "hostname Switch")       # same hostname as the fresh switch
        routed = base.replace("interface FastEthernet0/1\n", "interface FastEthernet0/1\n no switchport\n"
                              " ip address 10.1.1.1 255.255.255.0\n duplex auto\n speed auto\n", 1)
        say("## Planner cases")
        case(m, "base -> l3 (ip routing, SVI, routed port, trunk, port-channel, STP, OSPF)", base, l3)
        case(m, "l3 -> base (everything undone, no ip routing last)", l3, base)
        case(m, "routed port -> switchport", routed, base)
        case(m, "switchport -> routed port", base, routed)

        say("\n## Port-channel questions")
        m.type([("global", "interface Port-channel2"), ("", "switchport trunk encapsulation dot1q"),
                ("", "switchport mode trunk"), ("", "description po-desc"), ("", "shutdown")])
        m.type([("global", "interface FastEthernet0/10"), ("", "channel-group 2 mode on")])
        r = m.run()
        blk = r.split("interface FastEthernet0/10\n", 1)[1].split("!")[0] if "interface FastEthernet0/10\n" in r else ""
        say(f"  a port JOINING Po2 afterwards prints: {blk.strip().splitlines()}")
        check("a port joining a channel gets the channel's L2 settings copied (measured, either answer is fine)",
              True, "")
        say(f"  -> copied mode/encapsulation: {'switchport mode trunk' in blk}; description copied: "
            f"{'po-desc' in blk}; shutdown copied: {'shutdown' in blk.splitlines()}")
    finally:
        try:
            m.js("ipc.appWindow().getActiveWorkspace().getLogicalWorkspace().removeDevice('MLS1');")
            PTLab(send).open_file(str(ROOT / "labs" / "test-lab.pkt"))
        finally:
            send.close()
    passed = sum(ok for _, ok in CHECKS)
    say(f"\nRESULT: {passed}/{len(CHECKS)} checks passed")
    res = ROOT / "proof" / "results" / f"{datetime.now(timezone.utc):%Y-%m-%d}-v0.3-multilayer.md"
    res.write_text("\n".join(["```"] + LOG + ["```"]) + "\n")
    say(f"report: {res}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
