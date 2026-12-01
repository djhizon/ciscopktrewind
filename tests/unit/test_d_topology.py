"""Package D: the topology engine (diff, describe, coalesce_moves, inverse_ops)."""

from __future__ import annotations

import json
from dataclasses import replace

from hypothesis import given, settings
from hypothesis import strategies as st

from ciscopktrewind.topology import TopoChange, coalesce_moves, describe, diff, inverse_ops
from ciscopktrewind.transports import TopoDevice, TopoLink, TopoNote, Topology


# -- builders ------------------------------------------------------------------

def dev(key, name, model="PC-PT", x=100.0, y=100.0, power=True, serial=None, weak=False, type_=8):
    return TopoDevice(key=key, name=name, model=model, serial="" if weak else (serial or "S-" + key),
                      type=type_, x=x, y=y, power=power, weak_key=weak)


def link(ak, ap, bk, bp, cable="8100"):
    (ak, ap), (bk, bp) = sorted(((ak, ap), (bk, bp)))
    return TopoLink(ak, ap, bk, bp, cable)


def topo(devices, links=(), notes=(), description=None):
    return Topology(tuple(sorted(devices, key=lambda d: d.key)),
                    tuple(sorted(links, key=lambda x: (x.a_key, x.a_port, x.b_key, x.b_port))),
                    tuple(sorted(notes, key=lambda n: n.id)), description)


PC1 = dev("k-pc1", "PC1")
SW1 = dev("k-sw1", "SW1", model="2960-24TT", type_=1, x=300.0)
SRV1 = dev("k-srv1", "SRV1", model="Server-PT", type_=9, x=500.0)
L1 = link("k-pc1", "FastEthernet0", "k-sw1", "FastEthernet0/3")
BASE = topo([PC1, SW1, SRV1], [L1])


def only(changes):
    assert len(changes) == 1, changes
    return changes[0]


# -- simulator for Ops (what PT would do) -------------------------------------

class Refused(Exception):
    pass


READ_AS = {8108: "8102"}          # S14: console is created with 8108 and reads "8102"


def simulate(t: Topology, ops) -> Topology:
    devices = {d.key: d for d in t.devices}
    links = list(t.links)
    notes = {n.id: n for n in t.notes}
    description = t.description
    for op in ops:
        a = op.args
        if op.kind.startswith("note_") or op.kind == "description_set":
            assert op.device_name == "" and op.device_key == "" and op.guard.serial is None
            for key, want in op.guard.expect:
                if key.startswith("note:"):
                    held = notes.get(key[5:])
                    if (held.text if held else None) != want:
                        raise Refused(f"note {key[5:]} changed")
                elif key == "description":
                    if description != want:
                        raise Refused("description changed")
                else:
                    raise AssertionError(key)
            if op.kind == "note_add":
                assert op.guard.expect == ()
            if op.kind == "note_add":
                nid = "{new-%d}" % len(notes)          # PT gives a new id
                notes[nid] = TopoNote(nid, a["text"], a["x"], a["y"])
            elif op.kind == "note_remove":
                del notes[a["note_id"]]
            elif op.kind == "note_change":
                notes[a["note_id"]] = replace(notes[a["note_id"]], text=a["text"])
            else:
                description = a["text"]
            continue
        by_name = {d.name: d for d in devices.values()}
        d = by_name.get(op.device_name)
        if d is None or d.serial != op.guard.serial:
            raise Refused(f"guard serial failed for {op.device_name}")
        used = {(x.a_key, x.a_port) for x in links} | {(x.b_key, x.b_port) for x in links}
        for key, want in op.guard.expect:
            if key.startswith("link:"):
                port = key[5:]
                mine = [x for x in links if (d.key, port) in ((x.a_key, x.a_port), (x.b_key, x.b_port))]
                if want == "":
                    if mine:
                        raise Refused(f"port {port} taken")
                else:
                    names = {v.key: v.name for v in devices.values()}
                    peers = [f"{names[x.b_key]}:{x.b_port}" if (x.a_key, x.a_port) == (d.key, port)
                             else f"{names[x.a_key]}:{x.a_port}" for x in mine]
                    if peers != [want]:
                        raise Refused(f"port {port} not linked to {want}")
            elif key.startswith("peer_link:"):
                peer_name, port = key[len("peer_link:"):].split(":", 1)
                if want == "" and (by_name[peer_name].key, port) in used:
                    raise Refused(f"port {port} on {peer_name} taken")
            elif key.startswith("name_free:"):
                holder = by_name.get(key[len("name_free:"):])
                if want is True and holder is not None and holder.serial != op.guard.serial:
                    raise Refused("name taken")
            else:
                raise AssertionError(key)
        if op.kind == "link_create":
            assert isinstance(a["cable"], int)
            if by_name[a["b_name"]].serial != a["b_serial"]:
                raise Refused("b serial differs")
            other = by_name[a["b_name"]]
            assert other.key == a["b_key"]
            if (other.key, a["b_port"]) in used:
                raise Refused("b port taken")
            links.append(link(d.key, a["a_port"], other.key, a["b_port"], READ_AS.get(a["cable"], str(a["cable"]))))
        elif op.kind == "link_delete":
            hit = [x for x in links if (d.key, a["a_port"]) in ((x.a_key, x.a_port), (x.b_key, x.b_port))]
            assert len(hit) == 1
            links.remove(hit[0])
        elif op.kind == "device_remove":
            del devices[d.key]
            links = [x for x in links if d.key not in (x.a_key, x.b_key)]
        elif op.kind == "device_rename":
            devices[d.key] = replace(d, name=a["new_name"])
        elif op.kind == "device_move":
            devices[d.key] = replace(d, x=a["x"], y=a["y"])
        elif op.kind == "device_power":
            devices[d.key] = replace(d, power=a["on"])
        else:
            raise AssertionError(op.kind)
    return topo(devices.values(), links, notes.values(), description)


def undo_all(changes, now: Topology) -> Topology:
    for c in reversed(changes):
        ops, why = inverse_ops(c, now)
        assert why == "", (c, why)
        now = simulate(now, ops)
    return now


# -- diff + describe + inverse, every kind, both directions ---------------------

def test_no_change():
    assert diff(BASE, BASE) == ()


def test_link_removed_and_added():
    after = topo([PC1, SW1, SRV1])
    c = only(diff(BASE, after))
    assert c.kind == "link-removed" and c.device_key == "k-pc1" and c.after == {}
    assert describe(c) == "cable PC1 FastEthernet0 - SW1 FastEthernet0/3 unplugged"
    ops, why = inverse_ops(c, after)
    assert why == "" and [o.kind for o in ops] == ["link_create"]
    op = ops[0]
    assert op.device_name == "PC1" and op.guard.serial == PC1.serial
    assert op.guard.expect == (("link:FastEthernet0", ""), ("peer_link:SW1:FastEthernet0/3", ""))
    assert op.args == {"a_port": "FastEthernet0", "b_key": "k-sw1", "b_name": "SW1",
                       "b_serial": SW1.serial, "b_port": "FastEthernet0/3", "cable": 8100}
    assert simulate(after, ops) == BASE

    back = only(diff(after, BASE))
    assert back.kind == "link-added"
    assert describe(back) == "cable PC1 FastEthernet0 - SW1 FastEthernet0/3 plugged in"
    ops, why = inverse_ops(back, BASE)
    assert why == "" and [o.kind for o in ops] == ["link_delete"]
    assert ops[0].args == {"a_port": "FastEthernet0"} and ops[0].guard.serial == PC1.serial
    assert ops[0].guard.expect == (("link:FastEthernet0", "SW1:FastEthernet0/3"),)
    assert simulate(BASE, ops) == after


def test_link_ends_sorted_regardless_of_read_order():
    flipped = Topology(BASE.devices, (TopoLink("k-sw1", "FastEthernet0/3", "k-pc1", "FastEthernet0", "8100"),))
    assert diff(BASE, flipped) == ()


def test_link_recabled_both_ways():
    after = topo([PC1, SW1, SRV1], [replace(L1, cable="8101")])
    c = only(diff(BASE, after))
    assert c.kind == "link-recabled"
    assert describe(c) == "cable PC1 FastEthernet0 - SW1 FastEthernet0/3 changed from straight to cross-over"
    ops, why = inverse_ops(c, after)
    assert why == "" and [o.kind for o in ops] == ["link_delete", "link_create"]
    assert ops[1].args["cable"] == 8100
    assert simulate(after, ops) == BASE
    back = only(diff(after, BASE))
    assert describe(back).endswith("changed from cross-over to straight")
    assert simulate(BASE, inverse_ops(back, BASE)[0]) == after


def test_cable_names():
    def text(old, new):
        return describe(only(diff(topo([PC1, SW1], [replace(L1, cable=old)]),
                                  topo([PC1, SW1], [replace(L1, cable=new)]))))
    assert text("8102", "8103").endswith("from console to fiber")
    assert text("8106", "8107").endswith("from serial to auto")
    assert text("8102", "8104").endswith("from console to phone")
    assert text("8105", "8109").endswith("from cable-modem to wireless")
    assert text("8110", "9999").endswith("from coaxial to type 9999")


def test_moved_to_another_port_is_unplug_plus_plug():
    after = topo([PC1, SW1, SRV1], [link("k-pc1", "FastEthernet0", "k-sw1", "FastEthernet0/4")])
    kinds = [c.kind for c in diff(BASE, after)]
    assert kinds == ["link-removed", "link-added"]
    assert undo_all(diff(BASE, after), after) == BASE


def test_device_added_and_removed():
    pc9 = dev("k-pc9", "PC9")
    l9 = link("k-pc9", "FastEthernet0", "k-sw1", "FastEthernet0/9")
    after = topo([PC1, SW1, SRV1, pc9], [L1, l9])
    changes = diff(BASE, after)
    assert [c.kind for c in changes] == ["device-added", "link-added"]
    assert describe(changes[0]) == "PC9 (PC-PT) added"
    ops, why = inverse_ops(changes[0], after)
    assert why == "" and [o.kind for o in ops] == ["device_remove"]
    assert ops[0].device_name == "PC9" and ops[0].guard.serial == pc9.serial
    assert ops[0].args["cables"] == [{"a_name": "PC9", "a_port": "FastEthernet0", "b_name": "SW1",
                                      "b_port": "FastEthernet0/9", "cable": "8100"}]
    assert simulate(after, ops) == BASE
    assert undo_all(changes, after) == BASE

    back = diff(after, BASE)
    assert [c.kind for c in back] == ["device-removed"]     # its cables go with it, not listed apart
    assert describe(back[0]) == "PC9 removed"
    assert back[0].before["links"][0]["b_name"] == "SW1"
    assert inverse_ops(back[0], BASE) == ((), "a deleted device can only come back with rewind")


def test_renamed_moved_power_both_ways():
    after = topo([replace(PC1, name="Lab-PC"), SW1, replace(SRV1, x=10.0, y=20.0, power=False)], [L1])
    changes = diff(BASE, after)
    assert [c.kind for c in changes] == ["device-renamed", "device-power", "device-moved"]
    assert [describe(c) for c in changes] == ["PC1 renamed to Lab-PC", "SRV1 powered off", "SRV1 moved"]
    assert all(c.device_key == c.after["key"] for c in changes)
    ops = [inverse_ops(c, after) for c in changes]
    assert [(o[0][0].kind, o[0][0].device_name, o[0][0].args, o[1]) for o in ops] == [
        ("device_rename", "Lab-PC", {"new_name": "PC1"}, ""),
        ("device_power", "SRV1", {"on": True}, ""),
        ("device_move", "SRV1", {"x": 500.0, "y": 100.0}, ""),
    ]
    assert ops[0][0][0].guard.expect == (("name_free:PC1", True),)
    assert undo_all(changes, after) == BASE
    back = diff(after, BASE)
    assert [describe(c) for c in back] == ["Lab-PC renamed to PC1", "SRV1 powered on", "SRV1 moved"]
    assert undo_all(back, BASE) == after


def test_rename_is_by_key_not_by_name():
    # Two devices swap names: two renames, no add/remove, cables unchanged.
    after = topo([replace(PC1, name="SW1"), replace(SW1, name="PC1"), SRV1], [L1])
    assert [c.kind for c in diff(BASE, after)] == ["device-renamed", "device-renamed"]


def test_rename_plus_unplug_in_one_diff():
    after = topo([replace(PC1, name="Lab-PC"), SW1, SRV1])
    changes = diff(BASE, after)
    assert [c.kind for c in changes] == ["link-removed", "device-renamed"]
    assert describe(changes[0]) == "cable PC1 FastEthernet0 - SW1 FastEthernet0/3 unplugged"
    ops, why = inverse_ops(changes[0], after)
    assert why == "" and ops[0].device_name == "Lab-PC"      # the CURRENT name
    assert undo_all(changes, after) == BASE


def test_current_name_used_for_ops_after_a_later_rename():
    after = topo([PC1, SW1, SRV1])
    c = only(diff(BASE, after))
    later = topo([PC1, replace(SW1, name="Core")])
    ops, why = inverse_ops(c, later)
    assert why == "" and ops[0].args["b_name"] == "Core"
    assert ("peer_link:Core:FastEthernet0/3", "") in ops[0].guard.expect


# -- refusals -----------------------------------------------------------------

def test_port_taken_since():
    after = topo([PC1, SW1, SRV1])
    c = only(diff(BASE, after))
    taken = topo([PC1, SW1, SRV1], [link("k-srv1", "FastEthernet0", "k-sw1", "FastEthernet0/3")])
    assert inverse_ops(c, taken) == ((), "port FastEthernet0/3 on SW1 is in use now")
    taken_a = topo([PC1, SW1, SRV1], [link("k-pc1", "FastEthernet0", "k-srv1", "FastEthernet0")])
    assert inverse_ops(c, taken_a) == ((), "port FastEthernet0 on PC1 is in use now")


def test_device_gone_since():
    after = topo([PC1, SW1, SRV1])
    c = only(diff(BASE, after))
    assert inverse_ops(c, topo([PC1, SRV1])) == ((), "SW1 is no longer on the canvas")
    moved = only(diff(BASE, topo([PC1, SW1, replace(SRV1, x=1.0)], [L1])))
    assert inverse_ops(moved, topo([PC1, SW1])) == ((), "SRV1 is no longer on the canvas")
    pc9 = dev("k-pc9", "PC9")
    added = only(diff(BASE, topo([PC1, SW1, SRV1, pc9], [L1])))
    assert inverse_ops(added, BASE) == ((), "PC9 is already gone")


def test_cable_already_unplugged_since():
    added = only(diff(topo([PC1, SW1]), topo([PC1, SW1], [L1])))
    ops, why = inverse_ops(added, topo([PC1, SW1]))
    assert ops == () and why == "cable PC1 FastEthernet0 - SW1 FastEthernet0/3 is no longer plugged in"


def test_old_name_used_by_another_device():
    after = topo([replace(PC1, name="Lab-PC"), SW1, SRV1], [L1])
    c = only(diff(BASE, after))
    now = topo([replace(PC1, name="Lab-PC"), SW1, replace(SRV1, name="PC1")], [L1])
    assert inverse_ops(c, now) == ((), "the name PC1 is now used by another device")


def test_nothing_to_do_when_already_back():
    after = topo([replace(PC1, name="Lab-PC"), SW1, SRV1], [L1])
    c = only(diff(BASE, after))
    assert inverse_ops(c, BASE) == ((), "")


def test_weak_keys_matched_by_name_and_refused():
    w = dev("k-w-PC5", "PC5", weak=True)
    before = topo([w, SW1], [link("k-w-PC5", "FastEthernet0", "k-sw1", "FastEthernet0/1")])
    moved = topo([replace(w, x=1.0), SW1], [link("k-w-PC5", "FastEthernet0", "k-sw1", "FastEthernet0/1")])
    c = only(diff(before, moved))
    assert c.kind == "device-moved" and c.before["weak_key"] and c.after["weak_key"]
    ops, why = inverse_ops(c, moved)
    assert ops == () and why == "PC5 has no serial number, so this change can only be undone with rewind"

    unplugged = topo([w, SW1])
    lc = only(diff(before, unplugged))
    assert lc.kind == "link-removed" and lc.before["b_weak"] and not lc.before["a_weak"]
    assert inverse_ops(lc, unplugged)[1].startswith("PC5 has no serial number")

    # A weak device whose key changed (e.g. another model reading) is still matched by name.
    other_key = topo([replace(w, key="k-w-PC5-2"), SW1],
                     [link("k-w-PC5-2", "FastEthernet0", "k-sw1", "FastEthernet0/1")])
    assert diff(before, other_key) == ()

    # Renaming a weak device looks like removed + added (no key to follow).
    renamed = topo([replace(w, key="k-w-PC6", name="PC6"), SW1])
    kinds = [x.kind for x in diff(before, renamed)]
    assert kinds == ["device-removed", "device-added"]
    added = diff(before, renamed)[1]
    assert inverse_ops(added, renamed)[1].startswith("PC6 has no serial number")


# -- move coalescing ------------------------------------------------------------

def test_drag_of_ten_positions_is_one_change_back_to_start():
    t = BASE
    open_move = None
    for i in range(1, 11):
        nxt = topo([PC1, SW1, replace(SRV1, x=500.0 + 10 * i, y=100.0 + i)], [L1])
        changes = coalesce_moves(diff(t, nxt), open_move)
        open_move = only(changes)
        t = nxt
    assert open_move.before["x"] == 500.0 and open_move.before["y"] == 100.0
    assert open_move.after["x"] == 600.0 and open_move.after["y"] == 110.0
    ops, why = inverse_ops(open_move, t)
    assert why == "" and ops[0].args == {"x": 500.0, "y": 100.0}
    assert simulate(t, ops) == BASE


def test_coalesce_merges_within_one_batch_and_keeps_others():
    m1 = TopoChange("device-moved", "a", {"key": "a", "x": 0, "y": 0}, {"key": "a", "x": 1, "y": 1})
    m2 = TopoChange("device-moved", "a", {"key": "a", "x": 1, "y": 1}, {"key": "a", "x": 2, "y": 2})
    mb = TopoChange("device-moved", "b", {"key": "b", "x": 5, "y": 5}, {"key": "b", "x": 6, "y": 6})
    ren = TopoChange("device-renamed", "a", {"name": "A"}, {"name": "B"})
    out = coalesce_moves((ren, m1, mb, m2), None)
    assert out == (ren, TopoChange("device-moved", "a", m1.before, m2.after), mb)
    # A previous open move of another device or another kind doesn't merge.
    assert coalesce_moves((mb,), m1) == (mb,)
    assert coalesce_moves((m1,), ren) == (m1,)
    assert coalesce_moves((), m1) == ()


# -- ordering -----------------------------------------------------------------

def test_deterministic_order():
    pc9 = dev("k-pc9", "PC9")
    before = topo([PC1, SW1, SRV1, dev("k-old", "OLD")],
                  [L1, link("k-srv1", "FastEthernet0", "k-sw1", "FastEthernet0/5"),
                   link("k-old", "FastEthernet0", "k-sw1", "FastEthernet0/8")])
    after = topo([replace(PC1, name="Lab-PC", x=9.0, power=False), SW1, SRV1, pc9],
                 [replace(L1, cable="8101"), link("k-pc9", "FastEthernet0", "k-sw1", "FastEthernet0/9")])
    changes = diff(before, after)
    assert [c.kind for c in changes] == ["device-removed", "link-removed", "device-added", "link-added",
                                         "link-recabled", "device-renamed", "device-power", "device-moved"]
    shuffled = Topology(tuple(reversed(after.devices)), tuple(reversed(after.links)))
    assert diff(before, shuffled) == changes
    for c in changes:                                 # JSON-able for the timeline
        json.dumps({"before": c.before, "after": c.after})


# -- property: undoing diff(A, B) on B gives A ---------------------------------

PORTS = ("FastEthernet0", "FastEthernet1", "GigabitEthernet0/1")
CABLES = ("8100", "8101", "8102", "8103", "8106")
KEYS = tuple(f"k{i}" for i in range(6))


@st.composite
def lab_pair(draw):
    a_keys = draw(st.lists(st.sampled_from(KEYS), unique=True, min_size=1, max_size=4))
    extra = draw(st.lists(st.sampled_from([k for k in KEYS if k not in a_keys]), unique=True, max_size=2))
    pos = st.sampled_from((0.0, 50.0, 125.5))

    def devices(keys, prefix, renamed):
        out = []
        for k in keys:
            fresh = draw(st.booleans()) if renamed else False
            out.append(TopoDevice(key=k, name=(prefix + k) if fresh or not renamed else "A" + k, model="PC-PT",
                                  serial="S" + k, type=8, x=draw(pos), y=draw(pos), power=draw(st.booleans())))
        return out

    def links(keys):
        ends = [(k, p) for k in keys for p in PORTS]
        picked = draw(st.lists(st.sampled_from(ends), unique=True, max_size=8)) if ends else []
        used, out = set(), []
        for i in range(0, len(picked) - 1, 2):
            x, y = picked[i], picked[i + 1]
            if x in used or y in used or x[0] == y[0]:
                continue
            used |= {x, y}
            out.append(link(x[0], x[1], y[0], y[1], draw(st.sampled_from(CABLES))))
        return out

    a = topo(devices(a_keys, "A", False), links(a_keys))
    b = topo(devices(a_keys, "B", True) + devices(extra, "N", False), links(a_keys + extra))
    return a, b


@settings(max_examples=300, deadline=None)
@given(lab_pair())
def test_property_undo_of_diff_restores(pair):
    a, b = pair
    changes = diff(a, b)
    assert not any(c.kind == "device-removed" for c in changes)
    assert undo_all(changes, b) == a
    assert diff(a, a) == ()


# -- cable create enum (S14) ---------------------------------------------------------

def test_console_cable_recreated_with_8108():
    console = link("k-pc1", "RS232", "k-sw1", "Console", "8102")
    before, after = topo([PC1, SW1], [console]), topo([PC1, SW1])
    c = only(diff(before, after))
    assert describe(c) == "cable PC1 RS232 - SW1 Console unplugged"
    ops, why = inverse_ops(c, after)
    assert why == "" and ops[0].args["cable"] == 8108
    assert simulate(after, ops) == before
    recabled = topo([PC1, SW1], [replace(console, cable="8101")])
    rc = only(diff(before, recabled))
    assert describe(rc).endswith("from console to cross-over")
    ops, why = inverse_ops(rc, recabled)
    assert [o.kind for o in ops] == ["link_delete", "link_create"] and ops[1].args["cable"] == 8108
    assert ops[0].guard.expect == (("link:RS232", "SW1:Console"),)
    assert ops[1].guard.expect == (("link:RS232", ""), ("peer_link:SW1:Console", ""))
    assert simulate(recabled, ops) == before


def test_other_cables_created_with_their_own_number_and_odd_ones_refused():
    for cable in ("8103", "8106", "8110"):
        before, after = topo([PC1, SW1], [replace(L1, cable=cable)]), topo([PC1, SW1])
        ops, why = inverse_ops(only(diff(before, after)), after)
        assert why == "" and ops[0].args["cable"] == int(cable)
    before, after = topo([PC1, SW1], [replace(L1, cable="odd")]), topo([PC1, SW1])
    ops, why = inverse_ops(only(diff(before, after)), after)
    assert ops == () and why == "a cable of type odd can't be plugged back in; use rewind"


# -- notes and the lab description (S14) ------------------------------------------------

NOTE = TopoNote("{aaa}", "Subnet 192.168.1.0/24 for the  lab of group 3 and more text", 40.0, 60.0)


def test_note_added_and_removed():
    before, after = topo([PC1]), topo([PC1], notes=[NOTE])
    c = only(diff(before, after))
    assert c.kind == "note-added" and c.device_key == ""
    assert describe(c) == "note added: Subnet 192.168.1.0/24 for the lab of gro"
    ops, why = inverse_ops(c, after)
    assert why == "" and [(o.kind, o.args, o.device_name, o.guard.serial) for o in ops] == [
        ("note_remove", {"note_id": "{aaa}"}, "", None)]
    assert simulate(after, ops) == before
    assert inverse_ops(c, before) == ((), "that note is already gone")

    back = only(diff(after, before))
    assert back.kind == "note-removed" and describe(back) == "note removed"
    ops, why = inverse_ops(back, before)
    assert why == "" and ops[0].kind == "note_add"
    assert ops[0].args == {"text": NOTE.text, "x": 40.0, "y": 60.0}
    restored = simulate(before, ops)
    assert [(n.text, n.x, n.y) for n in restored.notes] == [(NOTE.text, 40.0, 60.0)]


def test_note_text_changed_and_move_alone_is_not_a_change():
    before = topo([PC1], notes=[NOTE])
    after = topo([PC1], notes=[replace(NOTE, text="new")])
    c = only(diff(before, after))
    assert c.kind == "note-changed" and describe(c) == "note text changed"
    ops, why = inverse_ops(c, after)
    assert why == "" and ops[0].kind == "note_change" and ops[0].args == {"note_id": "{aaa}", "text": NOTE.text}
    assert simulate(after, ops) == before
    assert inverse_ops(c, topo([PC1])) == ((), "that note is no longer on the canvas")
    assert inverse_ops(c, before) == ((), "")
    assert diff(before, topo([PC1], notes=[replace(NOTE, x=1.0)])) == ()


def test_description_changed_and_not_read():
    before, after = topo([PC1], description="Lab 4"), topo([PC1], description="Lab 5")
    c = only(diff(before, after))
    assert c.kind == "description-changed" and describe(c) == "lab description changed"
    ops, why = inverse_ops(c, after)
    assert why == "" and ops[0].kind == "description_set" and ops[0].args == {"text": "Lab 4"}
    assert simulate(after, ops) == before
    assert inverse_ops(c, before) == ((), "")
    assert diff(before, topo([PC1], description=None)) == ()
    assert diff(topo([PC1]), after) == ()


def test_canvas_changes_come_last_in_order():
    before = topo([PC1, SW1], [L1], notes=[NOTE, TopoNote("{bbb}", "b", 0.0, 0.0)], description="x")
    after = topo([replace(PC1, x=1.0), SW1], [L1],
                 notes=[replace(NOTE, text="changed"), TopoNote("{ccc}", "c", 0.0, 0.0)], description="y")
    changes = diff(before, after)
    assert [c.kind for c in changes] == ["device-moved", "note-removed", "note-added", "note-changed",
                                         "description-changed"]
    restored = undo_all(changes, after)
    assert restored.devices == before.devices and restored.description == "x"
    assert sorted((n.text, n.x, n.y) for n in restored.notes) == sorted((n.text, n.x, n.y) for n in before.notes)


@st.composite
def canvas_pair(draw):
    a, b = draw(lab_pair())
    texts = st.sampled_from(("", "x", "Subnet 10.0.0.0/8", "group 3"))
    descs = st.one_of(st.none(), texts)
    a_ids = draw(st.lists(st.sampled_from(("{1}", "{2}", "{3}")), unique=True, max_size=3))
    a_texts = draw(st.lists(st.sampled_from(("", "x", "Subnet 10.0.0.0/8", "group 3")), unique=True,
                            min_size=len(a_ids), max_size=len(a_ids)))
    # Distinct texts: two removed notes with the same text come back as one (note_add's undo
    # is idempotent by text, since PT reads note positions back oddly).
    a_notes = [TopoNote(i, t, float(n), 1.0) for n, (i, t) in enumerate(zip(a_ids, a_texts))]
    b_notes = [replace(n, text=draw(texts)) for n in a_notes if draw(st.booleans())]
    b_notes += [TopoNote(i, draw(texts), 3.0, 4.0) for i in draw(st.lists(st.sampled_from(("{7}", "{8}")),
                                                                          unique=True, max_size=2))]
    a_desc = draw(descs)
    b_desc = draw(descs) if a_desc is not None else None
    return (replace(a, notes=tuple(sorted(a_notes, key=lambda n: n.id)), description=a_desc),
            replace(b, notes=tuple(sorted(b_notes, key=lambda n: n.id)), description=b_desc))


def _shape(t: Topology):
    # Notes by text: a note is identified by its text (PT renumbers and mis-reads positions).
    return t.devices, t.links, sorted(n.text for n in t.notes), t.description


@settings(max_examples=300, deadline=None)
@given(canvas_pair())
def test_property_undo_restores_notes_and_description(pair):
    a, b = pair
    restored = undo_all(diff(a, b), b)
    if b.description is None:       # not read: never changed, never set back
        restored = replace(restored, description=a.description)
    assert _shape(restored) == _shape(a)


def test_guards_refuse_in_pt_when_the_lab_changed_after_planning():
    # Planned on one canvas, run on a later one: the in-PT guards catch it.
    after = topo([PC1, SW1, SRV1])
    ops, _ = inverse_ops(only(diff(BASE, after)), after)
    taken = topo([PC1, SW1, SRV1], [link("k-srv1", "FastEthernet0", "k-sw1", "FastEthernet0/3")])
    try:
        simulate(taken, ops)
        raise AssertionError("peer port guard did not refuse")
    except Refused as e:
        assert "SW1" in str(e)
    renamed = topo([replace(PC1, name="Lab-PC"), SW1, SRV1], [L1])
    rops, _ = inverse_ops(only(diff(BASE, renamed)), renamed)
    clash = topo([replace(PC1, name="Lab-PC"), SW1, replace(SRV1, name="PC1")], [L1])
    try:
        simulate(clash, rops)
        raise AssertionError("name guard did not refuse")
    except Refused as e:
        assert str(e) == "name taken"


def test_swapped_cable_is_never_deleted():
    # Undo "plugged in PC1-SW1"; meanwhile the student moved PC1's cable to SRV1.
    before, after = topo([PC1, SW1, SRV1]), BASE
    c = only(diff(before, after))
    ops, why = inverse_ops(c, after)
    assert why == ""
    swapped = topo([PC1, SW1, SRV1], [link("k-pc1", "FastEthernet0", "k-srv1", "FastEthernet0")])
    try:
        simulate(swapped, ops)
        raise AssertionError("link guard did not refuse")
    except Refused as e:
        assert "not linked to SW1:FastEthernet0/3" in str(e)
    # Python side, on a fresh read, refuses in plain words too.
    assert inverse_ops(c, swapped)[1].endswith("is no longer plugged in")
    # Same for the delete half of a recable.
    rc_after = topo([PC1, SW1, SRV1], [replace(L1, cable="8101")])
    rops, _ = inverse_ops(only(diff(BASE, rc_after)), rc_after)
    assert rops[0].guard.expect == (("link:FastEthernet0", "SW1:FastEthernet0/3"),)
    try:
        simulate(swapped, rops)
        raise AssertionError("recable delete guard did not refuse")
    except Refused:
        pass



def test_note_restore_is_idempotent():
    before, after = topo([PC1], notes=[NOTE]), topo([PC1])
    c = only(diff(before, after))
    now = after
    for _ in range(2):
        ops, why = inverse_ops(c, now)
        assert why == ""
        now = simulate(now, ops)
    assert [(n.text, n.x, n.y) for n in now.notes] == [(NOTE.text, NOTE.x, NOTE.y)]
    assert inverse_ops(c, now) == ((), "")


def test_password_note_is_redacted_in_describe_but_kept_raw():
    secret = TopoNote("{s}", "R1 enable secret: class\nline password cisco", 0.0, 0.0)
    c = only(diff(topo([PC1]), topo([PC1], notes=[secret])))
    line = describe(c)
    assert "class" not in line and "cisco" not in line and line.startswith("note added: R1 enable secret")
    assert c.after["text"] == secret.text          # raw: needed to put it back
    other = TopoNote("{p}", "the password is cisco123", 0.0, 0.0)
    assert "cisco123" not in describe(only(diff(topo([PC1]), topo([PC1], notes=[other]))))
    assert describe(only(diff(topo([PC1]), topo([PC1], notes=[replace(other, text="VLAN 10 is sales")])))) \
        == "note added: VLAN 10 is sales"


def test_weak_devices_pair_only_on_name_and_model():
    w = dev("w-PC5", "PC5", weak=True)
    other_model = replace(w, model="Laptop-PT", key="w-L-PC5", x=9.0)
    kinds = [c.kind for c in diff(topo([w]), topo([other_model]))]
    assert kinds == ["device-removed", "device-added"]


def test_duplicate_weak_devices_cannot_be_told_apart():
    w1 = dev("w-PC5", "PC5", weak=True, x=1.0)
    w2 = dev("w-PC5", "PC5", weak=True, x=2.0)
    before = topo([w1, w2])
    after = topo([w1, replace(w2, x=3.0)])
    changes = diff(before, after)
    assert {c.kind for c in changes} == {"device-removed", "device-added"}
    assert not any(c.kind == "device-moved" for c in changes)
    for c in changes:
        assert (c.before or c.after)["ambiguous"]
        ops, why = inverse_ops(c, after)
        assert ops == () and why == ("there are several PC-PT named PC5 without a serial number, "
                                     "so it can't tell which one changed; use rewind")
    # One before, two after: also ambiguous, nothing paired.
    assert {c.kind for c in diff(topo([w1]), after)} == {"device-removed", "device-added"}


# -- property: weak keys and duplicate names ----------------------------------------

@st.composite
def weak_pair(draw):
    a, b = draw(lab_pair())
    wnames = st.sampled_from(("W1", "W2"))
    wmodels = st.sampled_from(("PC-PT", "Laptop-PT"))

    def weaks():
        out = []
        for _ in range(draw(st.integers(0, 3))):
            name, model = draw(wnames), draw(wmodels)
            out.append(TopoDevice(key=f"w-{model}-{name}", name=name, model=model, serial="", type=8,
                                  x=draw(st.sampled_from((0.0, 7.0))), y=0.0, power=draw(st.booleans()),
                                  weak_key=True))
        return out

    wa, wb = weaks(), weaks()
    if wb and draw(st.booleans()):
        wb.append(wb[0])                                   # an exact duplicate
    links_b = list(b.links)
    if wb and b.devices:
        # A cable to a weak device, on a port strong cables never use (its undo is refused,
        # so it must not block the strong part from coming back).
        links_b.append(link(b.devices[0].key, "FastEthernet7", wb[0].key, "FastEthernet9"))
    return topo(list(a.devices) + wa, a.links), topo(list(b.devices) + wb, links_b)


@settings(max_examples=300, deadline=None)
@given(weak_pair())
def test_property_weak_and_duplicate_devices(pair):
    a, b = pair
    changes = diff(a, b)
    shuffled = Topology(tuple(reversed(b.devices)), tuple(reversed(b.links)))
    assert diff(a, shuffled) == changes                     # deterministic with duplicates

    def count(t, d):
        return sum(1 for x in t.devices if x.weak_key and (x.name, x.model) == (d["name"], d["model"]))

    now = b
    for c in reversed(changes):
        sides = [c.before, c.after]
        weak = any(s.get("weak_key") or s.get("a_weak") or s.get("b_weak") for s in sides)
        if c.kind.startswith("device-") and c.kind not in ("device-added", "device-removed") and weak:
            # Only a unique weak device on both sides is ever followed.
            assert count(a, c.before) == 1 and count(b, c.after) == 1
        ops, why = inverse_ops(c, now)
        if weak:
            assert ops == () and why
            continue
        if c.kind == "device-removed":
            continue
        assert why == "", (c, why)
        now = simulate(now, ops)

    def strong(t):
        keys = {d.key for d in t.devices if not d.weak_key}
        return (tuple(d for d in t.devices if not d.weak_key),
                tuple(x for x in t.links if x.a_key in keys and x.b_key in keys))
    assert strong(now) == strong(a)


def test_canvas_guards_refuse_when_changed_after_planning():
    # note-added -> note_remove expects the note's current text
    before, after = topo([PC1]), topo([PC1], notes=[NOTE])
    ops, _ = inverse_ops(only(diff(before, after)), after)
    assert ops[0].guard.expect == (("note:{aaa}", NOTE.text),)
    edited = topo([PC1], notes=[replace(NOTE, text="edited since")])
    try:
        simulate(edited, ops)
        raise AssertionError("note guard did not refuse")
    except Refused:
        pass
    # note-changed -> note_change expects the current text
    changed = topo([PC1], notes=[replace(NOTE, text="new")])
    ops, _ = inverse_ops(only(diff(after, changed)), changed)
    assert ops[0].guard.expect == (("note:{aaa}", "new"),)
    try:
        simulate(after, ops)
        raise AssertionError("note guard did not refuse")
    except Refused:
        pass
    # note-removed -> note_add expects nothing
    ops, _ = inverse_ops(only(diff(after, before)), before)
    assert ops[0].guard.expect == ()
    # description
    d4, d5 = topo([PC1], description="Lab 4"), topo([PC1], description="Lab 5")
    ops, _ = inverse_ops(only(diff(d4, d5)), d5)
    assert ops[0].guard.expect == (("description", "Lab 5"),)
    try:
        simulate(topo([PC1], description="Lab 6"), ops)
        raise AssertionError("description guard did not refuse")
    except Refused:
        pass


def test_link_create_passes_b_serial_and_pt_refuses_a_swapped_device():
    after = topo([PC1, SW1, SRV1])
    ops, _ = inverse_ops(only(diff(BASE, after)), after)
    assert ops[0].args["b_serial"] == SW1.serial
    impostor = topo([PC1, replace(SW1, key="k-sw2", serial="OTHER"), SRV1])
    try:
        simulate(impostor, ops)
        raise AssertionError("b_serial did not refuse")
    except Refused as e:
        assert str(e) == "b serial differs"


def test_readded_note_with_a_new_id_is_not_a_change():
    before = topo([PC1], notes=[NOTE])
    removed = topo([PC1])
    ops, _ = inverse_ops(only(diff(before, removed)), removed)
    restored = simulate(removed, ops)               # new id, as on PT
    assert restored.notes[0].id != NOTE.id
    assert diff(before, restored) == ()
    # PT reads the position back oddly: still the same note.
    odd = topo([PC1], notes=[TopoNote("{zzz}", NOTE.text, 30.0, 9.0)])
    assert diff(before, odd) == () and diff(odd, before) == ()
    # Different text is a real remove + add.
    other = topo([PC1], notes=[TopoNote("{zzz}", "other", NOTE.x, NOTE.y)])
    assert [c.kind for c in diff(before, other)] == ["note-removed", "note-added"]


def test_renumbered_notes_pair_by_text_then_position():
    n1 = TopoNote("{1}", "same", 0.0, 0.0)
    n2 = TopoNote("{2}", "same", 50.0, 50.0)
    n3 = TopoNote("{3}", "solo", 1.0, 1.0)
    before = topo([PC1], notes=[n1, n2, n3])
    # n2 re-added with a new id at its old place; n1 removed; n3 kept.
    after = topo([PC1], notes=[TopoNote("{9}", "same", 50.0, 50.0), n3])
    c = only(diff(before, after))
    assert c.kind == "note-removed" and c.before["id"] == "{1}"   # position broke the tie
    # Two identical texts, one re-added at an odd position: one note is still missing.
    after2 = topo([PC1], notes=[TopoNote("{9}", "same", 3.0, 3.0), n3])
    assert [x.kind for x in diff(before, after2)] == ["note-removed"]


def test_note_restore_is_idempotent_even_at_an_odd_position():
    before, after = topo([PC1], notes=[NOTE]), topo([PC1])
    c = only(diff(before, after))
    odd = topo([PC1], notes=[TopoNote("{new}", NOTE.text, 30.0, 9.0)])
    assert inverse_ops(c, odd) == ((), "")
