"""Review fixes in apply.py: note redo after a renumbered re-add, unknown 0.2 apply, unrecorded IOS work."""

import pytest

from ciscopktrewind import topology as topomod
from ciscopktrewind.apply import apply_topology, redo, restore, restore_ios
from ciscopktrewind.ops import OpResult
from ciscopktrewind.store import new_snapshot
from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import DeviceState, LabState, TopoNote, Topology, TransportError

from test_apply import BROKEN, ID, R1, ScriptedDevice, good
from test_g_support import ios_lab


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def snap(text):
    return new_snapshot(text, (), ID, source="test", taken_at="2026-12-01T00:00:00Z")


class NoteLab:
    def __init__(self, notes):
        self.topo = Topology((), (), tuple(notes))
        self.ran = []

    def read_lab(self, console=False, startup=(), tier="fast"):
        return LabState((), (), (), topology=self.topo)

    def run(self, op):
        self.ran.append(op)
        if op.kind == "note_remove":
            self.topo = Topology((), (), tuple(n for n in self.topo.notes if n.id != op.args["note_id"]))
        return OpResult(op.op_id, "applied")


def test_redo_of_note_removal_finds_the_renumbered_note():
    # #12 note-removed (N1); undo re-added it as N2; redo must remove N2 again.
    removed = {"id": "N1", "text": "Lab 3", "x": 10.0, "y": 20.0}
    entry = {"scope": "topology", "op": {"kind": "note-removed", "device_key": "", "before": removed, "after": {}}}
    lab = NoteLab([TopoNote("N2", "Lab 3", 10.0, 20.0)])
    r = redo(lab, entry, None)
    assert r.outcome == "checked", r
    assert [n.id for n in lab.topo.notes] == [] and len(lab.ran) == 1


def test_redo_of_note_removal_checks_the_right_note():
    removed = {"id": "N1", "text": "Lab 3", "x": 10.0, "y": 20.0}
    entry = {"scope": "topology", "op": {"kind": "note-removed", "device_key": "", "before": removed, "after": {}}}
    lab = NoteLab([TopoNote("N2", "Lab 3", 10.0, 20.0), TopoNote("N3", "other", 0.0, 0.0)])
    assert redo(lab, entry, None).outcome == "checked"
    assert [n.id for n in lab.topo.notes] == ["N3"]


def test_redo_of_note_removal_still_refuses_when_no_such_note():
    removed = {"id": "N1", "text": "Lab 3", "x": 10.0, "y": 20.0}
    entry = {"scope": "topology", "op": {"kind": "note-removed", "device_key": "", "before": removed, "after": {}}}
    r = redo(NoteLab([TopoNote("N9", "else", 0.0, 0.0)]), entry, None)
    assert r.outcome == "refused"


def test_plain_undo_of_a_gone_note_is_not_text_matched():
    added = {"id": "N1", "text": "Lab 3", "x": 1.0, "y": 1.0}
    lab = NoteLab([TopoNote("N2", "Lab 3", 1.0, 1.0)])
    r = apply_topology(lab, topomod.TopoChange("note-added", "", {}, added))
    assert r.outcome == "refused" and lab.ran == []


class DeafDevice(ScriptedDevice):
    """apply() types `ran` commands then gets no reply."""

    def __init__(self, states, ran, **kw):
        super().__init__(states, **kw)
        self.ran = ran

    def apply(self, commands):
        self.typed.extend(commands[:self.ran])
        raise TransportError("Packet Tracer did not answer")


def test_restore_unknown_apply_and_device_untouched_is_not_applied(store):
    dev = DeafDevice([BROKEN, BROKEN, BROKEN], 0)
    r = restore(dev, good(), store)
    assert r.outcome == "not-applied" and r.safety_snapshot_id


def test_restore_unknown_apply_and_device_reached_is_verified(store):
    dev = DeafDevice([BROKEN, BROKEN, R1], 2)
    r = restore(dev, good(), store)
    assert r.outcome == "verified" and r.safety_snapshot_id


def test_restore_unknown_apply_half_done_is_partial(store):
    two = BROKEN.replace("hostname R1", "hostname R9")       # two steps needed; the device ends in between
    dev = DeafDevice([two, two, BROKEN], 1)
    r = restore(dev, good(), store)
    assert r.outcome == "partial" and r.safety_snapshot_id


def test_restore_unknown_apply_and_unreadable_says_may_have_changed(store):
    dev = DeafDevice([BROKEN, BROKEN], 1, fail_read_at=3)
    r = restore(dev, good(), store)
    assert r.outcome == "failed" and "may or may not" in r.detail


def test_ios_undo_lists_work_the_timeline_never_saw(store):
    lab = ios_lab()                                   # device is BROKEN; target is R1
    recorded = snap(BROKEN)
    live = BROKEN + "ip route 10.0.0.0 255.0.0.0 1.1.1.1\n"
    lab.devices["R1"] = DeviceState(ID, live, None)
    r = restore_ios(lab, good(), store, dry_run=True, recorded=recorded)
    assert any("isn't in the history yet" in a and "ip route 10.0.0.0" in a for a in r.also), r.also


def test_ios_undo_without_unrecorded_work_adds_no_line(store):
    lab = ios_lab()
    r = restore_ios(lab, good(), store, dry_run=True, recorded=snap(BROKEN))
    assert r.also == ()


def test_unrecorded_secret_never_in_the_line(store):
    lab = ios_lab()
    lab.devices["R1"] = DeviceState(ID, BROKEN + "enable secret hunter2pass\n", None)
    r = restore_ios(lab, good(), store, dry_run=True, recorded=snap(BROKEN))
    assert "hunter2pass" not in " ".join(r.also)


# --- defect 7 through the timeline path (what api._prep_ios passes) and the VLAN regression ---

def _entry(to, key=None, **kw):
    from ciscopktrewind.store import device_key
    return {"at": "2026-12-01T00:00:00Z", "kind": "change", "scope": "ios", "device": "R1",
            "key": key or device_key(ID), "to": to, **kw}


def test_timeline_alone_finds_the_recorded_state_and_warns(store):
    rec = snap(BROKEN)
    store.save(rec)
    lab = ios_lab()
    lab.devices["R1"] = DeviceState(ID, BROKEN + "ip route 10.0.0.0 255.0.0.0 1.1.1.1\n", None)
    r = restore_ios(lab, good(), store, dry_run=True, timeline=[_entry(rec.id)])
    assert any("isn't in the history yet" in a and "ip route 10.0.0.0" in a for a in r.also), r.also


def test_timeline_path_without_unrecorded_work_adds_nothing(store):
    rec = snap(BROKEN)
    store.save(rec)
    r = restore_ios(ios_lab(), good(), store, dry_run=True, timeline=[_entry(rec.id)])
    assert r.also == ()


def test_timeline_path_ignores_unfinished_and_other_devices(store):
    rec = snap(BROKEN)
    store.save(rec)
    lab = ios_lab()
    lab.devices["R1"] = DeviceState(ID, BROKEN + "ip route 10.0.0.0 255.0.0.0 1.1.1.1\n", None)
    t = [_entry(rec.id), _entry("nope", result="failed"), _entry("other", key="somebody-else")]
    r = restore_ios(lab, good(), store, dry_run=True, timeline=t)
    assert any("isn't in the history yet" in a for a in r.also)


def test_timeline_path_with_missing_snapshot_does_not_fail(store):
    r = restore_ios(ios_lab(), good(), store, dry_run=True, timeline=[_entry("0" * 16)])
    assert r.outcome == "planned" and r.also == ()


def test_unreadable_vlans_do_not_make_a_false_warning():
    from ciscopktrewind.apply import _unrecorded_lines
    from ciscopktrewind.transports import VlanEntry
    rec = new_snapshot(BROKEN, (VlanEntry(1, "default"), VlanEntry(10, "x")), ID,
                       source="test", taken_at="2026-12-01T00:00:00Z")
    assert _unrecorded_lines(DeviceState(ID, BROKEN, None), rec, "R1") == ()


def test_undo_after_a_rewind_does_not_warn_about_the_rewinds_own_effect(store):
    from ciscopktrewind.store import device_key
    a, b = snap(BROKEN), snap(BROKEN + "ip route 10.0.0.0 255.0.0.0 1.1.1.1\n")
    store.save(a)
    store.save(b)
    k = device_key(ID)
    t = [_entry(a.id), {"kind": "savepoint", "name": "sp", "at": "2026-12-01T00:00:01Z"},
         _entry(b.id),
         {"kind": "rewind", "at": "2026-12-01T00:00:02Z", "device": "lab", "keys": [k],
          "to": "sp", "result": "checked"}]
    lab = ios_lab()
    lab.devices["R1"] = DeviceState(ID, BROKEN, None)           # live is A, as the rewind left it
    r = restore_ios(lab, good(), store, dry_run=True, timeline=t)
    assert not any("isn't in the history yet" in a_ for a_ in r.also), r.also
    from ciscopktrewind.apply import _recorded_from_timeline
    assert _recorded_from_timeline(store, ID, t) is None
    t[-1]["keys"] = ["somebody-else"]                           # another device's rewind: keep scanning
    assert _recorded_from_timeline(store, ID, t).id == b.id
    t[-1]["keys"] = []                                          # no keys: it touched everything
    assert _recorded_from_timeline(store, ID, t) is None


def test_command_result_and_restore_result_reprs_hide_secrets():
    from ciscopktrewind.apply import RestoreResult
    from ciscopktrewind.transports import CommandResult
    cr = CommandResult("password Zq9S", 0, "x password Zq9S")
    assert "Zq9S" not in repr(cr)
    rr = RestoreResult("restored", None, (cr,), None, None)
    assert "Zq9S" not in repr(rr)
