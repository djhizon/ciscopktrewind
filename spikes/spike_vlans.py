"""Spike 3: VLANs on a 2960. Are they in running-config, and can a deleted VLAN be restored?

Creates SW1 (2960-24TT) if missing, configures VLAN 10 STAFF / 20 GUEST with one
access port each, captures running-config + the VlanManager table, then for each
mistake: break, restore (structured apply, never `end`), read back both sources.
Also checks the `show startup-config` fix suggested to Mats2208 (newlines, commas).
"""

import json

from pt_send import send

SW = "SW1"
SETUP = [
    "vlan 10", " name STAFF",
    "vlan 20", " name GUEST",
    "interface FastEthernet0/1", " switchport mode access", " switchport access vlan 10",
    "interface FastEthernet0/2", " switchport mode access", " switchport access vlan 20",
]
MISTAKES = {
    "deleted VLAN 20": ["no vlan 20"],
    "renamed VLAN 10": ["vlan 10", " name WRONG"],
    "moved port to wrong VLAN": ["interface FastEthernet0/1", " switchport access vlan 20"],
}


def call(js: str):
    raw = send(js, 30)
    if raw is None or raw.startswith("PT_ERROR"):
        raise RuntimeError(raw)
    return json.loads(raw)


def dev(name: str) -> str:
    return f"var d=ipc.network().getDevice({json.dumps(name)});"


def ensure_switch() -> str:
    return call(
        dev(SW) + "if(!d){var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();"
        "d=ipc.network().getDevice(lw.addDevice(1,'2960-24TT',450,200));d.setName(" + json.dumps(SW) + ");}"
        "if(d.isBooting&&d.isBooting())d.skipBoot();reportResult(JSON.stringify(d.getName()+' '+d.getModel()));"
    )


def apply(lines: list[str]) -> list[int]:
    items = [[l.strip(), "" if l[:1].isspace() else "global"] for l in lines]
    return call(dev(SW) + f"var L={json.dumps(items)};var o=[];"
                "for(var i=0;i<L.length;i++){o.push(d.enterCommand(L[i][0],L[i][1]).first);}"
                "reportResult(JSON.stringify(o));")


def state() -> dict:
    return call(dev(SW) +
                "var run=String(d.enterCommand('show running-config','enable').second);"
                "var vm=d.getProcess('VlanManager');var v=[];"
                "if(vm){for(var i=0;i<vm.getVlanCount();i++){var x=vm.getVlanAt(i);v.push([x.getVlanNumber(),String(x.getName())]);}}"
                "var p1=d.getPort('FastEthernet0/1'),p2=d.getPort('FastEthernet0/2');"
                "reportResult(JSON.stringify({run:run,vlans:v,vm:!!vm,"
                "fa01:p1&&p1.getAccessVlan?p1.getAccessVlan():null,fa02:p2&&p2.getAccessVlan?p2.getAccessVlan():null}));")


def summary(s: dict) -> dict:
    user_vlans = sorted((n, nm) for n, nm in s["vlans"] if n not in (1, 1002, 1003, 1004, 1005))
    run_vlan_lines = [l for l in s["run"].splitlines() if l.startswith("vlan ") or l.startswith(" name ")]
    return {"vlans": user_vlans, "fa01": s["fa01"], "fa02": s["fa02"], "vlan_lines_in_running": run_vlan_lines}


def restore_plan(good: dict, cur: dict) -> list[str]:
    """Minimal VLAN-aware restore for the spike: recreate/rename VLANs, then port membership."""
    plan = []
    gv, cv = dict(good["vlans"]), dict(cur["vlans"])
    for n, nm in good["vlans"]:
        if cv.get(n) != nm:
            plan += [f"vlan {n}", f" name {nm}"]
    for n in cv:
        if n not in gv:
            plan += [f"no vlan {n}"]
    for port, key in (("FastEthernet0/1", "fa01"), ("FastEthernet0/2", "fa02")):
        if good[key] != cur[key]:
            plan += [f"interface {port}", f" switchport access vlan {good[key]}"]
    return plan


if __name__ == "__main__":
    # The startup-config fix proposed to Mats2208: newlines intact, commas kept?
    sc = call(dev("R1") + "d.enterCommand('interface GigabitEthernet0/2','global');"
              "d.enterCommand('description uplink, to core','');d.enterCommand('write memory','enable');"
              "var t=String(d.enterCommand('show startup-config','enable').second);"
              "d.enterCommand('interface GigabitEthernet0/2','global');d.enterCommand('no description','');"
              "d.enterCommand('write memory','enable');reportResult(JSON.stringify(t));")
    print("show startup-config keeps the comma line intact:",
          any(l.strip() == "description uplink, to core" for l in sc.splitlines()), "\n")

    print("switch:", ensure_switch())
    print("setup statuses:", apply(SETUP))
    good = summary(state())
    print("baseline:", good, "\n")
    for name, cmds in MISTAKES.items():
        cur = summary(state())
        if cur != good:
            apply(restore_plan(good, cur))
        typed = apply(cmds)
        broken = summary(state())
        plan = restore_plan(good, broken)
        res = apply(plan) if plan else []
        after = summary(state())
        ok = after == good and all(x == 0 for x in res)
        print(f"=== {name}: {'PASS' if ok else 'FAIL'}  (mistake statuses {typed})")
        print("  broken: ", {k: broken[k] for k in ('vlans', 'fa01', 'fa02')})
        print("  restore:", [p.strip() for p in plan], "statuses", res)
        if not ok:
            print("  after:  ", after)
        print()
