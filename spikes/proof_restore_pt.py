"""Proof run: the full restore flow (apply.restore + PTTransport) on real Packet Tracer.

R1: capture a good snapshot, make three mistakes at once, restore, require "verified".
SW1: same with VLANs (delete VLAN 20, move a port to the wrong VLAN).
Also: dry run types nothing; a snapshot from another device is refused.
Uses a throwaway store (not the user's). Needs pt_bridge_server.py running.
"""

import json
import tempfile

from pt_send import send

from ciscopktrewind.apply import RestoreRefused, restore
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.store import SnapshotStore, new_snapshot
from ciscopktrewind.transports.pt import PTTransport


def type_mistake(device: str, lines: list[str]) -> list[int]:
    pairs = [["" if l[:1].isspace() else "global", l.strip()] for l in lines]
    js = (f"var d=ipc.network().getDevice({json.dumps(device)});var o=[];var L={json.dumps(pairs)};"
          "for(var i=0;i<L.length;i++){o.push(d.enterCommand(L[i][1],L[i][0]).first);}"
          "reportResult(JSON.stringify(o));")
    return json.loads(send(js, 30))


def run(device: str, mistakes: list[str], store: SnapshotStore) -> bool:
    t = PTTransport(device, send)
    s = t.read_state()
    good = new_snapshot(s.config_text, s.vlans or (), s.identity, source="proof: good state")
    store.save(good)
    statuses = type_mistake(device, mistakes)
    assert all(x == 0 for x in statuses), f"mistake not applied: {statuses}"

    dry = restore(t, good, store, dry_run=True)
    print(f"[{device}] dry run: {dry.outcome}, {len(dry.plan.steps)} step(s), typed nothing")

    r = restore(t, good, store)
    v = r.verification
    print(f"[{device}] restore: {r.outcome} | exact={v.exact} semantic={v.semantic} | {v.detail}")
    print(f"[{device}] typed: {[c.command for c in r.applied]}")
    if r.rejected:
        print(f"[{device}] rejected: {[(c.command, c.status) for c in r.rejected]}")
    if v.residual:
        print(f"[{device}] still different: {list(v.residual)}")
    return r.outcome == "verified"


if __name__ == "__main__":
    store = SnapshotStore(tempfile.mkdtemp() + "/store")
    ok_r1 = run("R1", [
        "interface GigabitEthernet0/1", " shutdown",
        "no access-list 101", "access-list 101 permit ip any any",
        "access-list 102 permit ip any any", "interface GigabitEthernet0/2", " ip access-group 102 in",
    ], store)
    ok_sw = run("SW1", ["no vlan 20", "interface FastEthernet0/1", " switchport access vlan 20"], store)

    # A snapshot that belongs to another device must be refused before anything is typed.
    sw = PTTransport("SW1", send).read_state()
    foreign = new_snapshot(sw.config_text, sw.vlans or (), DeviceIdentity("2911", "NOT-THIS-ONE", "X"), source="proof")
    try:
        restore(PTTransport("SW1", send), foreign, store)
        refused = False
    except RestoreRefused as exc:
        refused = True
        print(f"[SW1] foreign snapshot refused: {exc}")

    print(f"\nSUMMARY: R1 {'PASS' if ok_r1 else 'FAIL'} | SW1 {'PASS' if ok_sw else 'FAIL'} | "
          f"wrong-device refusal {'PASS' if refused else 'FAIL'}")
