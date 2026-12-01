"""Regression tests for the watcher group's findings (lab.py)."""

import dataclasses

from ciscopktrewind.lab import Watcher
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.store import new_snapshot
from ciscopktrewind.transports import ConsoleRead, DeviceState, LabState, Topology

from tests.unit import test_f_watcher as fw
from tests.unit.test_f_watcher import (ID1, IDPC, K1, KPC, PCFACTS, R1, SHUT, SVC, kinds, make, pc, poll, state,
                                       topo)

store, clock = fw.store, fw.clock                                 # the fixtures


def changes(w):
    return [e for e in w.store.timeline(w.lab_id) if e["kind"] == "change"]


# --- host first seen on a fast read: its services are not "added" later ------------------

def test_services_first_read_on_a_later_full_poll_are_not_a_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state(tier="fast"))
    n = len(changes(w))
    lines = poll(w, clock, state(hosts=[pc(PCFACTS + SVC)], tier="full"))
    assert lines == [] and len(changes(w)) == n
    # and a real service change afterwards is still one change
    lines = poll(w, clock, state(hosts=[pc(PCFACTS + (("svc.dns.enabled", False), ("svc.http.enabled", True)))],
                                 tier="full"))
    assert len(lines) == 1 and len(changes(w)) == n + 1


def test_new_host_on_fast_poll_then_full_poll_is_no_phantom_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state(hosts=[], tier="full"))
    other = DeviceIdentity("Server-PT", "S7", "Server0")
    poll(w, clock, state(hosts=[pc(PCFACTS, "Server0", other)], tier="fast"))
    n = len(changes(w))
    lines = poll(w, clock, state(hosts=[pc(PCFACTS + SVC, "Server0", other)], tier="full"))
    assert lines == [] and len(changes(w)) == n


# --- 0.2 / own-op replay for unwatched -----------------------------------------------------

def test_a_rewind_written_by_0_2_is_not_reported_as_unwatched(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    poll(w, clock, state(SHUT))
    w.store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "savepoint", "device": "lab", "name": "P1",
                                       "summary": "save point", "ours": True})
    # (0.2: point taken, later rewound; the device is back at the pre-change state)
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "rewind", "device": "lab", "to": "P1",
                                     "summary": "rewound"})
    w2 = make(store, clock)
    lines = poll(w2, clock, state(R1))
    assert not any("nothing was watching" in l for l in lines)
    assert "unwatched" not in kinds(w2)


def test_an_undo_run_while_not_watching_is_not_reported_as_unwatched(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    poll(w, clock, state(SHUT))
    target = new_snapshot(R1, (), ID1, source="t").id
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "undo", "device": "R1", "key": K1, "undoes": 2,
                                     "to": target, "op_id": "u", "result": "checked", "keys": [K1], "ours": True})
    w2 = make(store, clock)
    lines = poll(w2, clock, state(R1))
    assert not any("nothing was watching" in l for l in lines)


def test_a_real_unwatched_change_is_still_reported(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    w2 = make(store, clock)
    lines = poll(w2, clock, state(SHUT))
    assert any("nothing was watching" in l for l in lines)


# --- clock going backwards ----------------------------------------------------------------

def test_a_clock_set_back_does_not_keep_an_intent_fresh(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    store.append_timeline(w.lab_id, {"at": "2026-12-01T10:00:00Z", "kind": "intent", "device": "R1", "key": K1,
                                     "op_id": "x", "action": "undo", "targets": []})
    clock.wall_s = 1_000_000.0
    w.clock = lambda: "2026-12-01T09:30:00Z"
    w.wall = lambda: clock.wall_s
    lines = w.poll(state(SHUT))
    assert len(lines) == 1 and changes(w)[-1].get("via") != "ours"


# --- a host change right after our undo is the student's --------------------------------------

def test_student_change_on_a_host_after_our_undo_is_not_ours(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    a = dict(PCFACTS, **{"host.dns": "1.1.1.1"})
    poll(w, clock, state(hosts=[pc(a.items())]))
    target = new_snapshot("", (), IDPC, source="t", facts=tuple(sorted(PCFACTS))).id
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "intent", "device": "PC1", "key": KPC,
                                     "op_id": "u", "action": "undo", "targets": [2]})
    store.save(new_snapshot("", (), IDPC, source="t", facts=tuple(sorted(PCFACTS))))
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "undo", "device": "PC1", "key": KPC, "undoes": 2,
                                     "to": target, "op_id": "u", "result": "checked", "keys": [KPC],
                                     "scope": "facts", "ours": True})
    poll(w, clock, state(hosts=[pc()]))                          # the undo lands: ours
    assert changes(w)[-1]["via"] == "ours"
    b = dict(PCFACTS, **{"host.gateway": "192.168.1.9"})
    lines = poll(w, clock, state(hosts=[pc(b.items())]))
    assert len(lines) == 1
    assert changes(w)[-1].get("via") != "ours" and not changes(w)[-1]["ours"]


# --- partial first topology read ---------------------------------------------------------------

def test_partial_first_topology_read_is_not_a_baseline(store, clock):
    w = make(store, clock)
    partial = state(topology=topo(links=False), complete=False)
    poll(w, clock, partial)
    assert w.topo is None
    n = len(changes(w))
    poll(w, clock, state())                                        # complete: the baseline
    assert len(changes(w)) == n
    assert [e["kind"] for e in store.timeline(w.lab_id) if e.get("scope") == "topology"] == ["baseline"]


def test_partial_first_read_with_a_stored_topology_never_removes_or_adds(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    w2 = make(store, clock)
    lines = poll(w2, clock, state(topology=topo(links=False), complete=False))
    assert not any("unplugged" in l or "nothing was watching" in l for l in lines)
    poll(w2, clock, state())
    assert [e for e in changes(w2) if e.get("scope") == "topology"] == []


# --- everything deleted ------------------------------------------------------------------------

def test_deleting_every_device_is_recorded_and_the_lab_keeps_its_id(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    empty = LabState((), (), (), topology=Topology((), ()), complete=True)
    lines = poll(w, clock, empty)
    assert any("removed" in l for l in lines)
    assert [e for e in changes(w) if e["kind"] == "change"]
    poll(w, clock, empty)
    assert not w.lab_changed(state())
    lines = poll(w, clock, state())
    assert w.next_lab_id is None
    assert not any("different lab" in l for l in lines)


# --- lab_for failure ----------------------------------------------------------------------------

def test_lab_for_failure_never_escapes_poll(monkeypatch, store, clock):
    w = Watcher(store, store.lab_for([], []), clock=clock.stamp, wall=lambda: clock.wall_s, mono=lambda: clock.mono_s)
    empty = LabState((), (), (), topology=Topology((), ()))
    poll(w, clock, empty)

    def boom(*a, **k):
        raise OSError(28, "No space left")
    monkeypatch.setattr(store, "lab_for", boom)
    lines = poll(w, clock, state())
    assert any("Can't switch history" in l and "still watching" in l for l in lines)
    assert w.next_lab_id is None
    assert not any("Can't switch" in l for l in poll(w, clock, state()))   # said once


# --- an op written after the read began --------------------------------------------------------

def test_intent_written_after_the_read_does_not_claim_the_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    clock.step()
    w.tier_wanted()                                                # the read begins here
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "intent", "device": "R1", "key": K1,
                                     "op_id": "late", "action": "undo", "targets": []})
    lines = w.poll(state(SHUT))
    assert len(lines) == 1 and changes(w)[-1].get("via") != "ours"


def test_intent_written_before_the_read_still_claims_the_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "intent", "device": "R1", "key": K1,
                                     "op_id": "early", "action": "undo", "targets": []})
    clock.step()
    w.tier_wanted()
    assert w.poll(state(SHUT)) == []
    assert changes(w)[-1]["via"] == "ours"


# --- duplicate names with one booting --------------------------------------------------------------

def test_duplicate_name_with_one_router_booting_is_not_attributed(store, clock):
    other = DeviceIdentity("2911", "S9", "R1")
    both = (("R1", DeviceState(ID1, R1, None)), ("R1", DeviceState(other, R1, None)))
    w = make(store, clock)
    poll(w, clock, state(devices=both, hosts=[]))
    only_b = (("R1", DeviceState(other, R1, None)),)
    con = (("R1", ConsoleRead("R1#\n", "R1#", 5)),)
    lab = dataclasses.replace(state(devices=only_b, hosts=[]), restarting=("R1",), consoles=con)
    poll(w, clock, lab)
    assert "reload" not in kinds(w)


# --- repair: a lab switch through an empty canvas, and services across a restart ---------------

def test_switching_labs_through_an_empty_canvas_is_detected(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    empty = LabState((), (), (), topology=Topology((), ()), complete=True)
    poll(w, clock, empty)
    poll(w, clock, empty)
    other = DeviceIdentity("2911", "R9-SERIAL", "R9")
    lab = LabState((("R9", DeviceState(other, "hostname R9\n", ())),), (), (), complete=True)
    lines = poll(w, clock, lab)
    assert any("R9" in l and "watching" in l for l in lines)
    assert not any("added" in l for l in lines)
    assert w.next_lab_id is not None


def test_services_unread_at_first_sight_are_not_unwatched_after_a_restart(store, clock):
    w = make(store, clock)
    poll(w, clock, state(hosts=[], tier="full"))
    other = DeviceIdentity("Server-PT", "S7", "Server0")
    poll(w, clock, state(hosts=[pc(PCFACTS, "Server0", other)], tier="fast"))
    w2 = make(store, clock)
    lines = poll(w2, clock, state(hosts=[pc(PCFACTS + SVC, "Server0", other)], tier="full"))
    assert not any("nothing was watching" in l for l in lines)
    assert "unwatched" not in kinds(w2)
