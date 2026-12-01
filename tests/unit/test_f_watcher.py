"""Watcher v2 (package F): keys not names, facts and topology changes, incomplete reads,
gaps, intents, unwatched changes, attribution across polls, lab switching, disk space.
Real store (tmp_path), real facts/topology engines, scripted LabStates."""

import dataclasses
from pathlib import Path

import pytest

from ciscopktrewind import lab as labmod
from ciscopktrewind.lab import Watcher
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.plan import UnsafePlanError
from ciscopktrewind.store import SnapshotStore, StoreError, device_key
from ciscopktrewind.timeline import undoable
from ciscopktrewind.transports import ConsoleRead, DeviceState, LabState, TopoDevice, TopoLink, Topology

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
SHUT = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
ID1 = DeviceIdentity("2911", "S1", "R1")
IDSW = DeviceIdentity("2960-24TT", "S2", "SW1")
IDPC = DeviceIdentity("PC-PT", "S3", "PC1")
K1, KSW, KPC = device_key(ID1), device_key(IDSW), device_key(IDPC)
PCFACTS = (("host.dns", "8.8.8.8"), ("host.gateway", "192.168.1.1"), ("port.FastEthernet0.dhcp", False),
           ("port.FastEthernet0.ip", "192.168.1.50"), ("port.FastEthernet0.mask", "255.255.255.0"))
SVC = (("svc.dns.enabled", True), ("svc.http.enabled", True))


class Time:
    """Stamps, wall clock and monotonic clock moved by hand."""

    def __init__(self):
        self.wall_s, self.mono_s = 1_000_000.0, 50.0

    def step(self, s=2.0, mono=None):
        self.wall_s += s
        self.mono_s += s if mono is None else mono

    def stamp(self):
        import datetime as dt
        return dt.datetime.fromtimestamp(self.wall_s, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def pc(facts=PCFACTS, name="PC1", ident=IDPC, unread=()):
    return (name, DeviceState(ident, "", None, facts=tuple(sorted(facts)), unread=unread))


def topo(links=True, pc_name="PC1", pc_x=10.0, extra=()):
    devs = [TopoDevice(K1, "R1", "2911", "S1", 0, 0, 0, True),
            TopoDevice(KSW, "SW1", "2960-24TT", "S2", 1, 5, 5, True),
            TopoDevice(KPC, pc_name, "PC-PT", "S3", 8, pc_x, 10, True), *extra]
    ls = (TopoLink(KPC, "FastEthernet0", KSW, "FastEthernet0/3", "8100"),) if links else ()
    ls = tuple(sorted(ls, key=lambda l: (l.a_key, l.a_port)))
    return Topology(tuple(sorted(devs, key=lambda d: d.key)), ls)


def state(r1=R1, hosts=None, topology=None, complete=True, pt=None, devices=None, consoles=(), tier="fast"):
    devs = devices if devices is not None else (("R1", DeviceState(ID1, r1, None)), ("SW1", DeviceState(IDSW, "hostname SW1\n", None)))
    return LabState(tuple(devs), (), (), consoles=consoles, hosts=tuple(hosts if hosts is not None else (pc(),)),
                    topology=topology if topology is not None else topo(), complete=complete, pt_time_ms=pt,
                    tier=tier)


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "st")


@pytest.fixture
def clock():
    return Time()


def make(store, clock, **kw):
    lab_id = store.lab_for([K1, KSW, KPC], ["R1", "SW1", "PC1"])
    return Watcher(store, lab_id, clock=clock.stamp, wall=lambda: clock.wall_s, mono=lambda: clock.mono_s, **kw)


def poll(w, clock, st, step=2.0, mono=None):
    clock.step(step, mono)
    return w.poll(st)


def kinds(w):
    return [e["kind"] for e in w.store.timeline(w.lab_id)]


# --- a. keys, not names -------------------------------------------------------------

def test_first_read_says_what_is_covered(store, clock):
    w = make(store, clock)
    lines = poll(w, clock, state())
    assert lines[0] == "Watching 3 devices. Every change on R1, SW1, PC1 and the cabling can be undone one by one."
    t = store.timeline(w.lab_id)
    assert [(e["kind"], e.get("scope")) for e in t] == [("baseline", "ios"), ("baseline", "ios"),
                                                        ("baseline", "facts"), ("baseline", "topology")]


def test_rename_is_one_topology_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    renamed = state(devices=(("Core", DeviceState(ID1, R1, None)), ("SW1", DeviceState(IDSW, "hostname SW1\n", None))),
                    topology=topo(extra=()), hosts=[pc(name="Lab-PC")])
    renamed = dataclasses.replace(renamed, topology=topo(pc_name="Lab-PC"))
    lines = poll(w, clock, renamed)
    assert [l[9:] for l in lines] == ["PC1 renamed to Lab-PC"]
    assert kinds(w)[4:] == ["change"]


def test_duplicate_display_names_never_flip(store, clock):
    other = DeviceIdentity("PC-PT", "S9", "PC1")
    w = make(store, clock)
    hosts = [pc(), pc(PCFACTS[:3], ident=other)]
    poll(w, clock, state(hosts=hosts))
    n = len(kinds(w))
    for order in (hosts, hosts[::-1], hosts):
        assert poll(w, clock, state(hosts=order)) == []
    assert len(kinds(w)) == n


# --- b. three scopes ------------------------------------------------------------------

def test_ios_change_wording_unchanged(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    lines = poll(w, clock, state(SHUT))
    assert len(lines) == 1 and lines[0].endswith("R1: interface GigabitEthernet0/1: shutdown")
    e = store.timeline(w.lab_id)[-1]
    assert e["scope"] == "ios" and e["key"] == K1


def test_describe_change_never_raises(monkeypatch, store, clock):
    def boom(*a, **k):
        raise UnsafePlanError("refusing")
    monkeypatch.setattr(labmod, "plan", boom)
    before, after = DeviceState(ID1, R1, None), DeviceState(ID1, SHUT, None)
    assert labmod.describe_change(before, after) == "configuration changed"


def test_host_setting_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    new = dict(PCFACTS, **{"port.FastEthernet0.ip": "10.9.9.9"})
    lines = poll(w, clock, state(hosts=[pc(new.items())]))
    assert [l[9:] for l in lines] == ["PC1: FastEthernet0 IP address 192.168.1.50 -> 10.9.9.9 (changed outside the CLI tab)"]
    e = store.timeline(w.lab_id)[-1]
    assert (e["scope"], e["keys"], e["via"]) == ("facts", ["port.FastEthernet0.ip"], "outside")
    assert store.load(IDPC, e["from"]).facts != store.load(IDPC, e["to"]).facts
    assert undoable(store.timeline(w.lab_id))[-1] == len(store.timeline(w.lab_id))


def test_services_only_from_a_full_read_and_unread_is_not_a_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state(hosts=[pc(PCFACTS + SVC)], tier="full"))
    assert poll(w, clock, state(hosts=[pc(PCFACTS)])) == []                  # fast tier: services not read
    off = PCFACTS + (("svc.dns.enabled", False), SVC[1])
    assert poll(w, clock, state(hosts=[pc(off)], tier="fast")) == []       # stray svc keys in a fast read: ignored
    assert poll(w, clock, state(hosts=[pc(PCFACTS[:3] + SVC, unread=("port.",))], tier="full")) == []
    lines = poll(w, clock, state(hosts=[pc(off)], tier="full"))
    assert len(lines) == 1 and "DNS service" in lines[0]


def test_full_tier_reads_services_even_when_there_are_none(store, clock):
    w = make(store, clock)
    poll(w, clock, state(hosts=[pc(PCFACTS + SVC)], tier="full"))
    lines = poll(w, clock, state(hosts=[pc(PCFACTS)], tier="full"))       # every service entry gone
    assert len(lines) == 1


def test_without_tier_services_are_inferred_from_the_keys(store, clock):
    w = make(store, clock)
    st = lambda f: dataclasses.replace(state(hosts=[pc(f)]), tier=None)    # an old fake: no tier
    poll(w, clock, st(PCFACTS + SVC))
    assert poll(w, clock, st(PCFACTS)) == []
    assert len(poll(w, clock, st(PCFACTS + (("svc.dns.enabled", False), SVC[1])))) == 1


def test_dhcp_renewal_is_not_a_change(store, clock):
    dhcp = dict(PCFACTS, **{"port.FastEthernet0.dhcp": True})
    w = make(store, clock)
    poll(w, clock, state(hosts=[pc(dhcp.items())]))
    renewed = dict(dhcp, **{"port.FastEthernet0.ip": "192.168.1.77"})
    assert poll(w, clock, state(hosts=[pc(renewed.items())])) == []


def test_cable_unplugged_wording_and_undoable(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    lines = poll(w, clock, state(topology=topo(links=False)))
    assert len(lines) == 1 and lines[0][9:].startswith("cable ") and lines[0].endswith(" unplugged")
    assert "PC1 FastEthernet0" in lines[0] and "SW1 FastEthernet0/3" in lines[0]
    e = store.timeline(w.lab_id)[-1]
    assert e["scope"] == "topology" and e["op"]["kind"] == "link-removed" and e["from"] and e["to"]
    assert store.load_topology(w.lab_id, e["from"]).links


def test_drag_is_one_move_once_it_settles(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    assert poll(w, clock, state(topology=topo(pc_x=20))) == []
    assert poll(w, clock, state(topology=topo(pc_x=30))) == []
    lines = poll(w, clock, state(topology=topo(pc_x=30)))
    assert len(lines) == 1 and "moved" in lines[0]
    e = store.timeline(w.lab_id)[-1]
    assert e["op"]["before"]["x"] == 10 and e["op"]["after"]["x"] == 30
    t = store.timeline(w.lab_id)
    assert len(t) not in undoable(t) and len(t) in undoable(t, include_moves=True)


def test_reorder_alone_records_nothing(store, clock):
    a, b = " ip address 10.0.0.1 255.255.255.252\n", " duplex auto\n"
    reordered = R1.replace(a + b, b + a, 1)
    assert reordered != R1
    w = make(store, clock)
    poll(w, clock, state())
    n = len(kinds(w))
    assert poll(w, clock, state(reordered)) == []
    assert len(kinds(w)) == n


# --- c. incomplete reads ----------------------------------------------------------------

def test_incomplete_read_never_removes(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    part = state(devices=(("R1", DeviceState(ID1, R1, None)),), hosts=[], topology=topo(links=False), complete=False)
    assert poll(w, clock, part) == []
    assert poll(w, clock, state()) == []                       # back: no "plugged in", no "new device"
    assert kinds(w).count("change") == 0 and "removed" not in kinds(w)


def test_incomplete_read_still_reports_what_it_read(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    part = state(SHUT, hosts=[], topology=topo(links=False), complete=False)
    lines = poll(w, clock, part)
    assert len(lines) == 1 and "shutdown" in lines[0]


def test_removal_from_a_complete_read_is_one_line(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    t = Topology(tuple(d for d in topo(links=False).devices if d.key != KPC), ())
    lines = poll(w, clock, state(hosts=[], topology=t))
    assert len(lines) == 1 and "PC1" in lines[0]


# --- d. gaps ------------------------------------------------------------------------------

def test_sleep_is_a_gap_and_changes_across_it_are_cause_unknown(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    lines = poll(w, clock, state(SHUT), step=300, mono=2)      # wall jumped, process slept
    gap = [e for e in store.timeline(w.lab_id) if e["kind"] == "gap"]
    assert gap and gap[0]["why"] == "asleep" and gap[0]["seconds"] == 300
    assert "asleep for 5 min" in lines[0]
    assert lines[1].endswith("(cause unknown: the computer was asleep for 300 s)")


def test_no_answer_gap(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    clock.step(5)
    w.read_failed("timeout")
    lines = poll(w, clock, state(SHUT), step=25)
    gap = [e for e in store.timeline(w.lab_id) if e["kind"] == "gap"][0]
    assert gap["why"] == "no-answer" and gap["console_intact"] is False
    assert "outside the CLI tab" not in lines[1]
    assert lines[1].endswith("(cause unknown: Packet Tracer wasn't answering for 30 s)")
    assert store.timeline(w.lab_id)[-1]["via"] == "unknown"


def test_pt_clock_jump_is_a_gap(store, clock):
    w = make(store, clock)
    poll(w, clock, state(pt=1_000))
    poll(w, clock, state(pt=40_000))
    assert [e["why"] for e in store.timeline(w.lab_id) if e["kind"] == "gap"] == ["stall"]


def test_short_stall_is_slow_not_silent(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    lines = poll(w, clock, state(SHUT), step=15, mono=15)
    assert lines[0][9:] == "Packet Tracer was slow to answer (15 s)."
    assert lines[1].endswith("(cause unknown: Packet Tracer was slow to answer (15 s))")
    lines = poll(w, clock, state(R1), step=45, mono=45)
    assert lines[0][9:] == "Packet Tracer wasn't answering for 45 s."


def test_typed_change_across_a_gap_with_intact_console_is_still_typed(store, clock):
    w = make(store, clock, log=True)
    con = "R1#\n"
    poll(w, clock, state(consoles=(("R1", ConsoleRead(con + "R1#", "R1#", 1000)),)))
    con += "R1#conf t\nR1(config)#interface GigabitEthernet0/1\nR1(config-if)#shutdown\n"
    w.read_failed()
    lines = poll(w, clock, state(SHUT, consoles=(("R1", ConsoleRead(con + "R1#", "R1#", 50000)),)), step=30)
    assert '(you typed "interface GigabitEthernet0/1", "shutdown")' in lines[-1]
    assert [e for e in store.timeline(w.lab_id) if e["kind"] == "gap"][0]["console_intact"] is True


def test_new_session_after_a_stop_is_a_not_watching_gap(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    clock.step(600)
    w2 = make(store, clock)
    lines = poll(w2, clock, state())
    assert any("Nothing was watching for 10 min" in l for l in lines)
    assert [e["why"] for e in store.timeline(w.lab_id) if e["kind"] == "gap"] == ["not-watching"]


# --- e. intents ----------------------------------------------------------------------------

def test_open_intent_labels_the_change_ours(store, clock):
    w = make(store, clock)
    poll(w, clock, state(SHUT))
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "intent", "device": "R1", "key": K1,
                                     "op_id": "op1", "action": "undo", "targets": [1]})
    assert poll(w, clock, state(R1)) == []
    e = store.timeline(w.lab_id)[-1]
    assert e["via"] == "ours" and e["ours"] is True
    # the op closes; the student's next change is theirs again
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "undo", "device": "R1", "key": K1,
                                     "undoes": 1, "op_id": "op1", "result": "checked"})
    assert len(poll(w, clock, state(SHUT))) == 1


def rewind_op(store, w, clock, keys=None):
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "intent", "device": "lab", "op_id": "rw",
                                     "action": "rewind", "targets": []})
    end = {"at": clock.stamp(), "kind": "rewind", "device": "lab", "to": "x", "op_id": "rw", "result": "checked"}
    if keys is not None:
        end["keys"] = keys
    store.append_timeline(w.lab_id, end)


def test_change_landing_after_a_rewind_is_ours_only_on_devices_it_was_expected_to_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    rewind_op(store, w, clock, keys=[K1, KSW, KPC])
    assert poll(w, clock, state(SHUT, topology=topo(links=False))) == []
    assert {e["via"] for e in store.timeline(w.lab_id)[-2:]} == {"ours"}


def test_closed_rewind_without_keys_never_claims_a_students_change(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    rewind_op(store, w, clock)
    assert len(poll(w, clock, state(SHUT))) == 1
    assert store.timeline(w.lab_id)[-1].get("via") != "ours"


def test_closed_rewind_with_keys_leaves_other_devices_alone(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    rewind_op(store, w, clock, keys=[K1])
    new = dict(PCFACTS, **{"host.dns": "1.1.1.1"})
    lines = poll(w, clock, state(hosts=[pc(new.items())]))
    assert len(lines) == 1 and "PC1" in lines[0]


def test_an_undo_applied_over_two_polls_is_ours_both_times(store, clock):
    from ciscopktrewind.store import new_snapshot
    both = SHUT.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n description x\n", 1)
    w = make(store, clock)
    poll(w, clock, state(both))
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "intent", "device": "R1", "key": K1,
                                     "op_id": "u1", "action": "undo", "targets": []})
    assert poll(w, clock, state(SHUT)) == []                    # first half, op still open
    target = new_snapshot(R1, (), ID1, source="t").id
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "undo", "device": "R1", "key": K1, "undoes": 1,
                                     "to": target, "op_id": "u1", "result": "checked", "keys": [K1]})
    assert poll(w, clock, state(R1)) == []                      # second half, after the op ended
    assert [e["via"] for e in store.timeline(w.lab_id) if e["kind"] == "change"] == ["ours", "ours"]
    assert len(poll(w, clock, state(SHUT))) == 1                # the student's own change again


def test_an_abandoned_intent_stops_claiming_changes(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "intent", "device": "R1", "key": K1,
                                     "op_id": "d1", "action": "undo", "targets": []})
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "abandoned", "op_id": "d1", "reason": "PT closed"})
    assert len(poll(w, clock, state(SHUT))) == 1


def test_stale_intent_does_not_hide_student_changes(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "intent", "device": "R1", "key": K1,
                                     "op_id": "dead", "action": "undo", "targets": []})
    assert len(poll(w, clock, state(SHUT), step=600, mono=600)) >= 1
    assert store.timeline(w.lab_id)[-1]["via"] != "ours"


# --- f. unwatched ------------------------------------------------------------------------

def test_changes_while_nothing_watched_are_recorded(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    new = dict(PCFACTS, **{"host.dns": "1.1.1.1"})
    w2 = make(store, clock)
    lines = poll(w2, clock, state(SHUT, hosts=[pc(new.items())], topology=topo(links=False)))
    un = [e for e in store.timeline(w.lab_id) if e["kind"] == "unwatched"]
    assert sorted(e["device"] for e in un) == ["PC1", "R1", "lab"]
    assert any("R1: changed while nothing was watching (interface GigabitEthernet0/1: shutdown)" in l for l in lines)
    assert any("PC1: changed while nothing was watching (DNS server" in l for l in lines)
    assert any("canvas changed while nothing was watching (cable " in l and "unplugged" in l for l in lines)


# --- g. attribution across polls -------------------------------------------------------------

def test_commands_typed_a_poll_earlier_are_named_and_typos_dropped(store, clock):
    w = make(store, clock, log=True)
    con = "R1#\n"
    read = lambda cfg: state(cfg, consoles=(("R1", ConsoleRead(con + "R1#", "R1#", 1000)),))
    poll(w, clock, read(R1))
    con += ("R1#conf t\nR1(config)#interface GigabitEthernet0/1\nR1(config-if)#shutdwn\n"
            "                         ^\n% Invalid input detected at '^' marker.\n"
            "R1(config-if)#shutdown\n")
    assert poll(w, clock, read(R1)) == []                       # PT hasn't applied it yet
    lines = poll(w, clock, read(SHUT))
    assert lines[-1].endswith('(you typed "interface GigabitEthernet0/1", "shutdown")')
    assert store.timeline(w.lab_id)[-1]["typed"] == ["interface GigabitEthernet0/1", "shutdown"]


# --- j, k, l. lab switching, no devices, disk space, store failures --------------------------

def test_a_different_lab_is_reported_not_recorded(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    n = len(kinds(w))
    idx = DeviceIdentity("2911", "X1", "R9")
    other = LabState((("R9", DeviceState(idx, "hostname R9\n", None)),), (), ())
    assert w.lab_changed(other)
    lines = poll(w, clock, other)
    assert lines == ["A different lab is open now (R9); watching it instead."]
    assert w.next_lab_id and w.next_lab_id != w.lab_id and len(kinds(w)) == n


def test_adding_devices_is_not_a_different_lab(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    many = [pc(PCFACTS, name=f"PC{i}", ident=DeviceIdentity("PC-PT", f"N{i}", f"PC{i}")) for i in range(10)]
    assert not w.lab_changed(state(hosts=[pc()] + many))


def test_no_devices_yet(store, clock):
    w = Watcher(store, store.lab_for([], []), clock=clock.stamp, wall=lambda: clock.wall_s, mono=lambda: clock.mono_s)
    empty = LabState((), (), (), topology=Topology((), ()))
    assert poll(w, clock, empty) == ["No devices yet; watching starts when you add one."]
    assert poll(w, clock, empty) == []
    lines = poll(w, clock, state())
    assert lines[0].startswith("Devices found (")
    assert w.next_lab_id is not None


def test_low_disk_space_warns_once_and_keeps_watching(monkeypatch, store, clock):
    monkeypatch.setattr(store, "has_space", lambda n: False)
    w = make(store, clock)
    lines = poll(w, clock, state())
    assert sum("disk is nearly full" in l for l in lines) == 1 and w.low_space
    lines = poll(w, clock, state(SHUT))
    assert not any("disk" in l for l in lines) and "shutdown" in lines[-1]


def test_a_store_failure_never_stops_the_watch(monkeypatch, store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    real = store.save
    calls = {"n": 0}

    def flaky(snap):
        calls["n"] += 1
        if calls["n"] == 1:
            raise StoreError("written by a newer version")
        return real(snap)
    monkeypatch.setattr(store, "save", flaky)
    lines = poll(w, clock, state(SHUT))
    assert any("couldn't save this change" in l for l in lines)
    lines = poll(w, clock, state(SHUT))
    assert any("shutdown" in l for l in lines)


def test_reload_tracking_is_keyed_by_device(store, clock):
    w = make(store, clock, log=True)
    con = lambda up: (("R1", ConsoleRead("R1#\nR1#", "R1#", up)),)
    poll(w, clock, state(consoles=con(5000)))
    lines = poll(w, clock, state(consoles=con(10)))
    assert any("R1: reloaded" in l for l in lines)
    assert store.timeline(w.lab_id)[-1]["key"] == K1


# --- review fixes: robustness, duplicate names, first sight, long timelines ---------------------

def test_any_error_while_recording_is_one_line_and_the_move_is_kept(monkeypatch, store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    poll(w, clock, state(topology=topo(pc_x=20)))               # a drag starts
    real = store.append_timeline
    fail = {"on": True}

    def flaky(lab_id, entry):
        if fail["on"] and entry.get("scope") == "topology":
            raise RuntimeError("boom")
        return real(lab_id, entry)
    monkeypatch.setattr(store, "append_timeline", flaky)
    lines = poll(w, clock, state(topology=topo(pc_x=20)))      # settles, but can't be recorded
    assert lines == [lines[0]] and "Couldn't record the canvas changes (RuntimeError); still watching." in lines[0]
    assert w.open_moves                                          # not lost
    fail["on"] = False
    lines = poll(w, clock, state(topology=topo(pc_x=20)))
    assert any("moved" in l for l in lines) and not w.open_moves


def test_unexpected_error_in_one_device_never_stops_the_watch(monkeypatch, store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    monkeypatch.setattr(labmod, "new_snapshot", lambda *a, **k: (_ for _ in ()).throw(KeyError("x")))
    lines = poll(w, clock, state(SHUT))
    assert any("R1: couldn't save this change (KeyError)" in l for l in lines)


def test_two_routers_with_the_same_name(store, clock):
    other = DeviceIdentity("2911", "S7", "R1")
    devs = lambda a, b: (("R1", DeviceState(ID1, a, None)), ("R1", DeviceState(other, b, None)))
    cons = lambda up: (("R1", ConsoleRead("R1#\nR1#", "R1#", up)),)
    w = make(store, clock, log=True)
    poll(w, clock, state(devices=devs(R1, R1), consoles=cons(5000)))
    lines = poll(w, clock, state(devices=devs(R1, SHUT), consoles=cons(10)))   # uptime "drops": ambiguous
    assert not any("reloaded" in l for l in lines)
    assert len(lines) == 1 and "shutdown" in lines[0]
    assert store.timeline(w.lab_id)[-1]["key"] == device_key(other)
    assert poll(w, clock, state(devices=devs(R1, SHUT)[::-1], consoles=cons(20))) == []


def test_unwatched_is_noticed_when_a_device_first_appears_later(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    w2 = make(store, clock)
    poll(w2, clock, state(hosts=[], topology=Topology(tuple(d for d in topo(False).devices if d.key != KPC), ())))
    new = dict(PCFACTS, **{"host.dns": "1.1.1.1"})
    lines = poll(w2, clock, state(hosts=[pc(new.items())]))
    assert any("PC1: changed while nothing was watching (DNS server" in l for l in lines)


def test_unwatched_canvas_uses_the_whole_timeline(store, clock):
    w = make(store, clock)
    poll(w, clock, state())
    for i in range(250):
        store.append_timeline(w.lab_id, {"at": clock.stamp(), "kind": "savepoint", "device": "lab", "name": f"p{i}"})
    w2 = make(store, clock)
    lines = poll(w2, clock, state(topology=topo(links=False)))
    assert any("canvas changed while nothing was watching" in l for l in lines)
