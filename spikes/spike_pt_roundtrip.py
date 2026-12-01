"""Spike 1 (honest round trip): break -> undo -> verify on a real Packet Tracer router.

Rules learned the hard way (see docs later):
  * the target is always a running-config captured from the device, never hand-written text;
  * every mistake must apply with status 0 AND change the config, or the case is void;
  * a restore passes only with zero rejected lines and canonical equality afterwards.

Diff/undo is hier_config here on purpose: this measures where it is right or wrong on
PT before we write our own planner. Needs pt_bridge_server.py running and R1 (2911).
"""

import hashlib
import json
import sys

from hier_config import Platform, WorkflowRemediation, get_hconfig

from pt_send import send

DEVICE = "R1"

# Known-good lab config, typed once to build the baseline. Indented = sub-mode line.
SETUP = """\
hostname R1
ip dhcp excluded-address 192.168.1.1 192.168.1.10
ip dhcp pool LAN1
 network 192.168.1.0 255.255.255.0
 default-router 192.168.1.1
interface GigabitEthernet0/0
 description LAN
 ip address 192.168.1.1 255.255.255.0
 ip access-group 101 in
 no shutdown
interface GigabitEthernet0/1
 no description
 ip address 10.0.0.1 255.255.255.252
 no shutdown
no router ospf 1
router ospf 1
 router-id 1.1.1.1
 network 192.168.1.0 0.0.0.255 area 0
 network 10.0.0.0 0.0.0.3 area 0
no access-list 101
access-list 101 deny tcp any any eq 23
access-list 101 permit ip any any
line vty 0 4
 password cisco
 login
"""

# What a student types to make each mistake, starting from the baseline.
MISTAKES = {
    "shutdown wrong port": ["interface GigabitEthernet0/1", " shutdown"],
    "removed OSPF network": ["router ospf 1", " no network 10.0.0.0 0.0.0.3 area 0"],
    "wrong wildcard mask": [
        "router ospf 1",
        " no network 192.168.1.0 0.0.0.255 area 0",
        " network 192.168.1.0 0.0.0.254 area 0",
    ],
    "changed interface IP": ["interface GigabitEthernet0/1", " ip address 10.0.0.2 255.255.255.252"],
    "ACL applied wrong direction": [
        "interface GigabitEthernet0/0", " no ip access-group 101 in", " ip access-group 101 out",
    ],
    "removed whole OSPF process": ["no router ospf 1"],
    "added extra static route": ["ip route 0.0.0.0 0.0.0.0 10.0.0.9"],
    "numbered ACL: added deny-all line": ["access-list 101 deny ip any any"],
    "numbered ACL: lost first line": ["no access-list 101", "access-list 101 permit ip any any"],
    "deleted ACL still applied": ["no access-list 101"],
    "changed vty password": ["line vty 0 4", " password class"],
    "deleted DHCP pool": ["no ip dhcp pool LAN1"],
}


def _js_str(v) -> str:
    return json.dumps(v, ensure_ascii=True)


def apply(lines: list[str]) -> list[tuple[str, int]]:
    """Type lines; top-level in 'global' mode, indented in the current sub-mode."""
    items = [[ln.strip(), "" if ln[:1].isspace() else "global"] for ln in lines if ln.strip()]
    js = (
        f"var d=ipc.network().getDevice({_js_str(DEVICE)});var out=[];var L={_js_str(items)};"
        "for(var i=0;i<L.length;i++){var r=d.enterCommand(L[i][0],L[i][1]);out.push([L[i][0],r.first]);}"
        "d.enterCommand('end','');reportResult(JSON.stringify(out));"
    )
    return [tuple(x) for x in json.loads(_call(js))]


def capture() -> str:
    js = (
        f"var d=ipc.network().getDevice({_js_str(DEVICE)});"
        "reportResult(JSON.stringify(String(d.enterCommand('show running-config','enable').second)));"
    )
    return json.loads(_call(js))


def _call(js: str) -> str:
    raw = send(js, 30)
    if raw is None or raw.startswith("PT_ERROR"):
        raise RuntimeError(f"PT call failed: {raw}")
    return raw


def canonical(text: str) -> list[str]:
    """Drop volatile/no-op lines; keep order and indentation."""
    out = []
    for ln in text.replace("\r", "").split("\n"):
        s = ln.strip()
        if not s or s == "!" or s == "end" or s.startswith(("Building configuration", "Current configuration")):
            continue
        out.append(ln.rstrip())
    return out


def digest(text: str) -> str:
    return hashlib.sha256("\n".join(canonical(text)).encode()).hexdigest()[:12]


def undo_plan(current: str, target: str) -> list[str]:
    cur = get_hconfig(Platform.CISCO_IOS, "\n".join(canonical(current)))
    tgt = get_hconfig(Platform.CISCO_IOS, "\n".join(canonical(target)))
    return WorkflowRemediation(cur, tgt).remediation_config.dump_simple()


def first_diff(a: str, b: str) -> list[str]:
    ca, cb = canonical(a), canonical(b)
    only_a = [l for l in ca if l not in cb]
    only_b = [l for l in cb if l not in ca]
    order = "" if only_a or only_b or ca == cb else " (same lines, different order)"
    return [f"- {l}" for l in only_a][:6] + [f"+ {l}" for l in only_b][:6] + ([order] if order else [])


def reset_to(base: str) -> None:
    cur = capture()
    if digest(cur) == digest(base):
        return
    apply(undo_plan(cur, base))
    if digest(capture()) != digest(base):
        # Numbered ACLs and DHCP pools may need rebuilding: fall back to re-typing SETUP.
        apply(SETUP.splitlines())
        if digest(capture()) != digest(base):
            raise SystemExit("cannot reset R1 to the baseline; stop and inspect:\n" + "\n".join(first_diff(capture(), base)))


if __name__ == "__main__":
    only = sys.argv[1:] or list(MISTAKES)
    setup_status = apply(SETUP.splitlines())
    bad = [(c, s) for c, s in setup_status if s != 0 and not c.startswith("no ")]
    if bad:
        raise SystemExit(f"baseline setup rejected lines: {bad}")
    base = capture()
    print(f"baseline captured from device: {len(canonical(base))} lines, hash {digest(base)}\n")

    rows = []
    for name in only:
        reset_to(base)
        typed = apply(MISTAKES[name])
        broken = capture()
        if any(s != 0 for _, s in typed) or digest(broken) == digest(base):
            print(f"=== {name}: VOID (mistake did not apply: {typed})\n")
            rows.append((name, "void"))
            continue
        plan = undo_plan(broken, base)
        result = apply(plan) if plan else []
        rejected = [(c, s) for c, s in result if s != 0]
        after = capture()
        ok = not rejected and digest(after) == digest(base)
        rows.append((name, "pass" if ok else "FAIL"))
        print(f"=== {name}: {'PASS' if ok else 'FAIL'}")
        print("  undo:", [p.strip() for p in plan])
        if rejected:
            print("  rejected:", rejected)
        if not ok:
            print("  diff vs baseline:", first_diff(after, base))
        print()

    print("SUMMARY:", ", ".join(f"{n}={r}" for n, r in rows))
    print(f"pass {sum(r == 'pass' for _, r in rows)} / fail {sum(r == 'FAIL' for _, r in rows)} / void {sum(r == 'void' for _, r in rows)}")
