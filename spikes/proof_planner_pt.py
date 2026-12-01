"""Proof run: ciscopktrewind's own planner on a real Packet Tracer router.

Same idea as spike 1, with `ciscopktrewind.plan` instead of hier_config:
  baseline = a fresh capture of R1;
  for each mistake: reset to baseline (with our own planner), type the mistake,
  capture, plan the undo, type it (never `end`), capture again, and require
  every command accepted (status 0) and the result equivalent to the baseline.
A case where the mistake itself was rejected or changed nothing is VOID.

Needs pt_bridge_server.py running and R1 (2911) in the lab.
"""

import json
import sys

from pt_send import send

from ciscopktrewind.normalize import config_digest
from ciscopktrewind.plan import diff_is_empty, plan, to_commands

DEVICE = "R1"

# What a student types for each mistake (indented = inside the sub-mode above).
MISTAKES = {
    "shutdown wrong port": ["interface GigabitEthernet0/1", " shutdown"],
    "removed OSPF network": ["router ospf 1", " no network 10.0.0.0 0.0.0.3 area 0"],
    "wrong wildcard mask": ["router ospf 1", " no network 192.168.1.0 0.0.0.255 area 0",
                            " network 192.168.1.0 0.0.0.254 area 0"],
    "changed interface IP": ["interface GigabitEthernet0/1", " ip address 10.0.0.2 255.255.255.252"],
    "ACL applied wrong direction": ["interface GigabitEthernet0/0", " no ip access-group 101 in",
                                    " ip access-group 101 out"],
    "removed whole OSPF process": ["no router ospf 1"],
    "added extra static route": ["ip route 0.0.0.0 0.0.0.0 10.0.0.9"],
    "numbered ACL: added deny-all line": ["access-list 101 deny ip any any"],
    "numbered ACL: lost first line": ["no access-list 101", "access-list 101 permit ip any any"],
    "deleted ACL still applied": ["no access-list 101"],
    "changed vty password": ["line vty 0 4", " password class"],
    "deleted DHCP pool": ["no ip dhcp pool LAN1"],
    # new since spike 1
    "changed banner": ["banner motd #Hacked by a typo#"],
    "extra ACL applied to a port": ["access-list 102 permit ip any any",
                                    "interface GigabitEthernet0/2", " ip access-group 102 in"],
    "wrong description on a port": ["interface GigabitEthernet0/0", " description oops wrong port"],
}


def call(js: str):
    raw = send(js, 30)
    if raw is None or raw.startswith("PT_ERROR"):
        raise RuntimeError(f"PT call failed: {raw}")
    return json.loads(raw)


def type_lines(pairs: list[tuple[str, str]]) -> list[tuple[str, int]]:
    js = (f"var d=ipc.network().getDevice({json.dumps(DEVICE)});var o=[];var L={json.dumps(pairs)};"
          "for(var i=0;i<L.length;i++){o.push([L[i][1],d.enterCommand(L[i][1],L[i][0]).first]);}"
          "reportResult(JSON.stringify(o));")
    return [tuple(x) for x in call(js)]


def mistake_pairs(lines: list[str]) -> list[tuple[str, str]]:
    return [("" if l[:1].isspace() else "global", l.strip()) for l in lines]


def capture() -> str:
    return call(f"var d=ipc.network().getDevice({json.dumps(DEVICE)});"
                "reportResult(JSON.stringify(String(d.enterCommand('show running-config','enable').second)));")


def restore(target: str) -> tuple[list, list]:
    cmds = to_commands(plan(capture(), target))
    res = type_lines(cmds) if cmds else []
    return cmds, [(c, s) for c, s in res if s != 0]


if __name__ == "__main__":
    only = sys.argv[1:] or list(MISTAKES)
    base = capture()
    print(f"baseline: fresh capture of {DEVICE}, {len(base.splitlines())} lines, digest {config_digest(base)[:12]}\n")
    rows = []
    for name in only:
        _, rej = restore(base)
        if rej or not diff_is_empty(capture(), base):
            raise SystemExit(f"could not reset {DEVICE} to the baseline before {name!r}: {rej}")
        typed = type_lines(mistake_pairs(MISTAKES[name]))
        broken = capture()
        if any(s != 0 for _, s in typed) or diff_is_empty(broken, base):
            rows.append((name, "void"))
            print(f"=== {name}: VOID (mistake statuses {[s for _, s in typed]})\n")
            continue
        cmds, rejected = restore(base)
        after = capture()
        ok = not rejected and diff_is_empty(after, base)
        exact = config_digest(after) == config_digest(base)
        rows.append((name, "pass" if ok else "FAIL"))
        print(f"=== {name}: {'PASS' if ok else 'FAIL'}{'' if exact or not ok else '  (equivalent; line order differs)'}")
        print("  undo:", [c for _, c in cmds])
        if rejected:
            print("  rejected:", rejected)
        if not ok:
            print("  still differs:", [c for _, c in to_commands(plan(after, base))])
        print()
    passed = sum(r == "pass" for _, r in rows)
    failed = sum(r == "FAIL" for _, r in rows)
    print(f"SUMMARY: pass {passed} / fail {failed} / void {sum(r == 'void' for _, r in rows)} of {len(rows)}")
