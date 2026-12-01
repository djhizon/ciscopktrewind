"""The lab watcher and undo selection, offline (scripted lab reads, real R1 capture)."""

from pathlib import Path

import pytest

from ciscopktrewind.lab import NothingToUndo, Watcher, choose_undo, undoable
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.store import SnapshotStore, device_key
from ciscopktrewind.transports import DeviceState, LabState

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
SHUT = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
ROUTE = SHUT.replace("ip classless\n", "ip classless\nip route 0.0.0.0 0.0.0.0 10.0.0.9\n", 1)
ID1 = DeviceIdentity("2911", "S1", "R1")
ID2 = DeviceIdentity("2960-24TT", "S2", "SW1")
PC = ("PC1", "PC-PT", "S3")
CABLE = ("PC1", "FastEthernet0", "SW1", "FastEthernet0/3", "8100")


def lab(r1=R1, sw="hostname SW1\n", others=(PC,), links=(CABLE,), r1_present=True):
    devs = ((("R1", DeviceState(ID1, r1, None)),) if r1_present else ()) + (("SW1", DeviceState(ID2, sw, None)),)
    return LabState(devs, tuple(others), tuple(links))


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


@pytest.fixture
def watcher(store):
    ticks = iter(f"2026-12-01T10:00:{i:02d}Z" for i in range(60))
    lab_id = store.lab_for([device_key(ID1), device_key(ID2)], ["R1", "SW1"])
    return Watcher(store, lab_id, clock=lambda: next(ticks))


def test_first_read_sets_starting_points_and_explains_coverage(watcher, store):
    lines = watcher.poll(lab())
    assert lines[0].startswith("Watching 3 devices.") and "PC1 and the cabling are covered by save points" in lines[0]
    assert [e["kind"] for e in store.timeline(watcher.lab_id)] == ["baseline", "baseline"]


def test_a_change_is_saved_recorded_and_described(watcher, store):
    watcher.poll(lab())
    lines = watcher.poll(lab(SHUT))
    assert len(lines) == 1 and lines[0].endswith("R1: interface GigabitEthernet0/1: shutdown")
    e = store.timeline(watcher.lab_id)[-1]
    assert e["kind"] == "change" and e["device"] == "R1" and e["from"] and e["to"] and not e["ours"]
    assert store.load(ID1, e["to"]).config_text == SHUT


def test_no_change_no_noise(watcher, store):
    watcher.poll(lab())
    assert watcher.poll(lab()) == []
    assert len(store.timeline(watcher.lab_id)) == 2


def test_devices_and_cables_coming_and_going(watcher, store):
    watcher.poll(lab())
    lines = watcher.poll(lab(others=(), links=()))
    assert any("PC1: removed" in l for l in lines)
    assert any("cable PC1 FastEthernet0 - SW1 FastEthernet0/3 unplugged" in l for l in lines)
    lines = watcher.poll(lab(r1_present=False, others=(), links=()))
    assert any("R1: removed" in l for l in lines)


def test_our_own_undo_is_recognised(watcher, store):
    watcher.poll(lab())
    watcher.poll(lab(SHUT))
    change = store.timeline(watcher.lab_id)[-1]
    store.append_timeline(watcher.lab_id, {"kind": "undo", "device": "R1", "undoes": 3, "to": change["from"]})
    assert watcher.poll(lab()) == []                      # silent: it was us
    assert store.timeline(watcher.lab_id)[-1]["ours"] is True


def test_our_undo_is_recognised_even_if_pt_reorders_lines(watcher, store):
    watcher.poll(lab())
    watcher.poll(lab(SHUT))
    change = store.timeline(watcher.lab_id)[-1]
    store.append_timeline(watcher.lab_id, {"kind": "undo", "device": "R1", "undoes": 3, "to": change["from"]})
    a, b = " ip address 10.0.0.1 255.255.255.252\n", " duplex auto\n"
    reordered = R1.replace(a + b, b + a, 1)
    assert reordered != R1
    assert watcher.poll(lab(reordered)) == []
    assert store.timeline(watcher.lab_id)[-1]["ours"] is True


def test_secrets_never_appear_in_summaries(watcher, store):
    watcher.poll(lab())
    lines = watcher.poll(lab(R1.replace("password 7 0822455D0A16", "password 7 0822404F1A0A")))
    assert "0822404F1A0A" not in "".join(lines)
    assert "0822404F1A0A" not in store.timeline(watcher.lab_id)[-1]["summary"]


# --- choosing what to undo ---------------------------------------------------------

def tl(*entries):
    return [dict(e) for e in entries]


CHG = lambda dev, n: {"kind": "change", "device": dev, "from": f"f{n}", "to": f"t{n}", "ours": False}


def test_latest_change_by_default():
    t = tl(CHG("R1", 1), CHG("SW1", 2))
    assert choose_undo(t).number == 2


def test_by_device_and_later_changes_are_flagged():
    t = tl(CHG("R1", 1), CHG("SW1", 2), CHG("R1", 3))
    c = choose_undo(t, "R1")
    assert c.number == 3 and c.also_reverts == ()
    c = choose_undo(t, "1")
    assert c.number == 1 and c.also_reverts == (3,)


def test_repeated_undo_walks_back():
    t = tl(CHG("R1", 1), CHG("R1", 2), {"kind": "undo", "device": "R1", "undoes": 2, "to": "f2"},
           {"kind": "change", "device": "R1", "from": "t2", "to": "f2", "ours": True})
    assert undoable(t) == [1]
    assert choose_undo(t).number == 1


def test_clear_reasons_when_something_cant_be_undone():
    t = tl({"kind": "cable", "device": "PC1-SW1"}, CHG("R1", 2))
    with pytest.raises(NothingToUndo, match="rewind"):
        choose_undo(t, "1")
    with pytest.raises(NothingToUndo, match="nothing to undo for SW1"):
        choose_undo(t, "SW1")
    with pytest.raises(NothingToUndo):
        choose_undo([])


def test_same_lab_is_recognised_after_a_device_is_added(store):
    a = store.lab_for(["k1", "k2", "k3"], ["R1", "SW1", "PC1"])
    assert store.lab_for(["k1", "k2", "k3", "k4"], ["R1", "SW1", "PC1", "PC2"]) == a
    assert store.lab_for(["x1", "x2"], ["R9", "SW9"]) != a


def test_changes_taken_back_by_a_rewind_are_not_undoable():
    t = tl(CHG("R1", 1), {"kind": "savepoint", "name": "P1"}, CHG("R1", 3), {"kind": "cable", "device": "x"},
           {"kind": "rewind", "to": "P1"}, CHG("SW1", 6))
    assert undoable(t) == [1, 6]
    with pytest.raises(NothingToUndo, match="rewind already took it back"):
        choose_undo(t, "3")
