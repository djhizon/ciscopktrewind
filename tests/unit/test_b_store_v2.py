"""Package B (0.3): store v2. Format-2 snapshots, canvases, the lab pointer, tolerant
timeline, save-point naming/retention/manifest, Windows reads and privacy, forget, has_space."""

import json
import os
import shutil
import stat
import sys
import threading
from pathlib import Path

import pytest

import ciscopktrewind.store as store_mod
from ciscopktrewind.model import DeviceIdentity, Snapshot, VlanEntry
from ciscopktrewind.normalize import snapshot_digest, state_digest
from ciscopktrewind.redact import REDACTED
from ciscopktrewind.store import (
    CorruptSnapshotError,
    SnapshotStore,
    StoreError,
    UnknownFormatError,
    device_key,
    new_snapshot,
)
from ciscopktrewind.transports import TopoDevice, TopoLink, Topology

POSIX = sys.platform != "win32"
PC = DeviceIdentity(model="PC-PT", serial="PTT0810AB12", hostname="PC1")
SRV = DeviceIdentity(model="Server-PT", serial="PTT0810CD34", hostname="Server0")
FACTS = (("host.gateway", "192.168.1.1"), ("port.FastEthernet0.dhcp", False),
         ("port.FastEthernet0.ip", "192.168.1.10"), ("port.FastEthernet0.mtu", 1500))
SRV_FACTS = (("svc.ftp.enabled", True), ("svc.ftp.user.bob.password", "hunter2"),
             ("svc.ftp.user.bob.perm", "RWDNL"), ("svc.ntp.md5", "ntpk3y"))


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def fsnap(facts=FACTS, ident=PC, text="", at="2026-12-01T10:00:00Z"):
    return new_snapshot(text, (), ident, source="test", taken_at=at, facts=facts)


def snap_path(store, s):
    return next(store.root.rglob(f"snapshots/{s.id}.json"))


# --- format 2 -------------------------------------------------------------------------

def test_facts_snapshot_round_trips_as_format_2(store):
    s = fsnap()
    assert store.save(s) is True
    data = json.loads(snap_path(store, s).read_text(encoding="utf-8"))
    assert data["format"] == 2 and data["facts"][0] == ["host.gateway", "192.168.1.1"]
    back = store.load(PC, s.id)
    assert back == s and back.facts == FACTS
    assert isinstance(dict(back.facts)["port.FastEthernet0.dhcp"], bool)
    assert isinstance(dict(back.facts)["port.FastEthernet0.mtu"], int)


def test_without_facts_it_is_still_format_1_with_the_same_id(store):
    s = new_snapshot("hostname R1\n", (VlanEntry(10, "A"),), PC, source="t", taken_at="2026-12-01T10:00:00Z")
    assert s.id == state_digest("hostname R1\n", (VlanEntry(10, "A"),))
    store.save(s)
    data = json.loads(snap_path(store, s).read_text(encoding="utf-8"))
    assert data["format"] == 1 and "facts" not in data


def test_format_2_id_is_in_its_own_domain():
    text, vlans = "hostname R1\n", (VlanEntry(1, "default"),)
    v1 = snapshot_digest(text, vlans)
    v2 = snapshot_digest(text, vlans, (("host.gateway", "1.1.1.1"),))
    assert v1 == state_digest(text, vlans) and v2 != v1
    assert snapshot_digest(text, vlans, (("host.gateway", "1.1.1.2"),)) != v2
    # true and 1 are different facts
    assert snapshot_digest("", (), (("x", True),)) != snapshot_digest("", (), (("x", 1),))


def test_facts_are_sorted_by_new_snapshot():
    s = fsnap(facts=tuple(reversed(FACTS)))
    assert s.facts == FACTS and s.id == fsnap().id


def test_unsorted_or_bad_facts_are_refused_on_save(store):
    good = fsnap()
    bad = Snapshot(id=good.id, config_text="", vlans=(), identity=PC, source="t", origin="captured",
                   taken_at=good.taken_at, facts=tuple(reversed(FACTS)))
    with pytest.raises(StoreError):
        store.save(bad)
    float_fact = Snapshot(id="0" * 64, config_text="", vlans=(), identity=PC, source="t", origin="captured",
                          taken_at=good.taken_at, facts=(("a", 1.5),))
    with pytest.raises(StoreError):
        store.save(float_fact)


def test_id_must_cover_the_facts(store):
    s = fsnap()
    lying = Snapshot(id=state_digest("", ()), config_text="", vlans=(), identity=PC, source="t",
                     origin="captured", taken_at=s.taken_at, facts=s.facts)
    with pytest.raises(StoreError):
        store.save(lying)


@pytest.mark.parametrize("edit", [
    lambda d: d["facts"].__setitem__(0, ["host.gateway", "10.6.6.6"]),
    lambda d: d["facts"].append(["zz.extra", "1"]),
    lambda d: d.__setitem__("facts", []),
    lambda d: d.pop("facts"),
])
def test_checksum_covers_the_facts(store, edit):
    s = fsnap()
    store.save(s)
    path = snap_path(store, s)
    data = json.loads(path.read_text(encoding="utf-8"))
    edit(data)
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CorruptSnapshotError):
        store.load(PC, s.id)


def test_checksum_recomputed_after_editing_facts_still_fails_on_the_id(store):
    s = fsnap()
    store.save(s)
    path = snap_path(store, s)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["facts"][0] = ["host.gateway", "10.6.6.6"]
    data["checksum"] = store_mod._checksum(data)
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CorruptSnapshotError):
        store.load(PC, s.id)


def test_unknown_format_is_reported_and_never_overwritten(store):
    """Defect 25: 0.2 overwrote a format-2 file it couldn't read."""
    s = fsnap()
    store.save(s)
    path = snap_path(store, s)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["format"] = 3
    data["new_field"] = "from the future"
    future = json.dumps(data)
    path.write_text(future, encoding="utf-8")
    with pytest.raises(CorruptSnapshotError):
        store.load(PC, s.id)
    with pytest.raises(UnknownFormatError):
        store.save(s)
    assert path.read_text(encoding="utf-8") == future


@pytest.mark.parametrize("junk", ["garbage", '{"format": 2}', '{"format": 1, "id": 5}', "[]", '{"format": "2"}'])
def test_damaged_known_format_is_repaired(store, junk):
    s = fsnap()
    store.save(s)
    snap_path(store, s).write_text(junk, encoding="utf-8")
    assert store.save(s) is True
    assert store.load(PC, s.id) == s


def test_format_1_file_with_a_checksum_failure_is_repaired(store):
    s = new_snapshot("hostname R1\n", (), PC, source="t", taken_at="2026-12-01T10:00:00Z")
    store.save(s)
    path = snap_path(store, s)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["checksum"] = "0" * 64
    path.write_text(json.dumps(data), encoding="utf-8")
    assert store.save(s) is True
    assert store.load(PC, s.id) == s


def test_export_redacts_secret_and_unknown_facts(store):
    s = fsnap(facts=SRV_FACTS + (("zz.unknown.key", "maybe-secret"),), ident=SRV)
    store.save(s)
    out = store.export(SRV, s.id)
    for secret in ("hunter2", "ntpk3y", "maybe-secret"):
        assert secret not in out
    assert "svc.ftp.user.bob.password = " + REDACTED in out
    assert 'svc.ftp.user.bob.perm = "RWDNL"' in out and "svc.ftp.enabled = true" in out
    raw = store.export(SRV, s.id, redact=False)
    assert "hunter2" in raw and "ntpk3y" in raw


def test_export_of_format_1_is_unchanged(store):
    s = new_snapshot("hostname R1\n", (VlanEntry(10, "A"),), PC, source="t", taken_at="2026-12-01T10:00:00Z")
    store.save(s)
    assert store.export(PC, s.id) == ("hostname R1\n! ciscopktrewind: VLAN table (not part of running-config "
                                      "on this device)\n!   vlan 10 A\n")


def test_facts_snapshot_repr_has_no_secrets():
    assert "hunter2" not in repr(fsnap(facts=SRV_FACTS, ident=SRV))


# --- canvases ---------------------------------------------------------------------------

LAB = "0123456789abcdef"
TOPO = Topology(
    devices=(TopoDevice("a" * 32, "R1", "2911", "S1", 0, 100.0, 50.5, True),
             TopoDevice("b" * 32, "PC 1 é", "PC-PT", "", 8, -3, 0, False, weak_key=True)),
    links=(TopoLink("a" * 32, "GigabitEthernet0/0", "b" * 32, "FastEthernet0", "8100"),),
)


def test_topology_round_trip_and_content_addressing(store):
    tid = store.save_topology(LAB, TOPO)
    assert store.load_topology(LAB, tid) == TOPO
    assert store.save_topology(LAB, TOPO) == tid
    files = list((store.lab_dir(LAB) / "topology").glob("*.json"))
    assert [f.stem for f in files] == [tid]
    moved = Topology(devices=(TOPO.devices[0], TopoDevice("b" * 32, "PC 1 é", "PC-PT", "", 8, -3, 1, False, True)),
                     links=TOPO.links)
    assert store.save_topology(LAB, moved) != tid


def test_topology_order_does_not_change_its_id(store):
    shuffled = Topology(devices=tuple(reversed(TOPO.devices)), links=TOPO.links)
    assert store.save_topology(LAB, shuffled) == store.save_topology(LAB, TOPO)


def test_tampered_topology_is_refused(store):
    tid = store.save_topology(LAB, TOPO)
    path = store.lab_dir(LAB) / "topology" / f"{tid}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["devices"][0]["name"] = "EVIL"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CorruptSnapshotError):
        store.load_topology(LAB, tid)
    assert store.save_topology(LAB, TOPO) == tid             # repaired
    assert store.load_topology(LAB, tid) == TOPO


def test_future_topology_is_not_overwritten(store):
    tid = store.save_topology(LAB, TOPO)
    path = store.lab_dir(LAB) / "topology" / f"{tid}.json"
    path.write_text('{"format": 9}', encoding="utf-8")
    with pytest.raises(UnknownFormatError):
        store.save_topology(LAB, TOPO)
    assert path.read_text(encoding="utf-8") == '{"format": 9}'


@pytest.mark.parametrize("bad", ["../x", "a" * 63, "A" * 64, ""])
def test_topology_ids_are_validated(store, bad):
    with pytest.raises(StoreError):
        store.load_topology(LAB, bad)


# --- the lab pointer --------------------------------------------------------------------

def test_no_pointer_is_none(store):
    assert store.current_lab() is None


def test_pointer_round_trip_and_watching(store, monkeypatch):
    store.set_current_lab(LAB, "C:\\Users\\Ana Lú\\lab 1.pkt", os.getpid())
    cur = store.current_lab()
    assert cur["lab_id"] == LAB and cur["active_file"] == "C:\\Users\\Ana Lú\\lab 1.pkt"
    assert cur["pid"] == os.getpid() and cur["watching"] is True and cur["heartbeat_at"]
    assert set(cur) >= {"lab_id", "active_file", "pid", "heartbeat_at", "watching"}
    later = store_mod._now() + 60
    monkeypatch.setattr(store_mod, "_now", lambda: later)
    assert store.current_lab()["watching"] is False           # no heartbeat for a minute
    assert store.heartbeat(LAB) is True
    assert store.current_lab()["watching"] is True


def test_pointer_without_a_watcher_is_not_watching(store):
    store.set_current_lab(LAB, None, None)
    cur = store.current_lab()
    assert cur["pid"] is None and cur["watching"] is False and cur["active_file"] is None


def test_pointer_with_a_dead_pid_is_not_watching(store, monkeypatch):
    store.set_current_lab(LAB, "x.pkt", 999999)
    monkeypatch.setattr(store_mod, "_pid_alive", lambda pid: pid == os.getpid())
    assert store.current_lab()["watching"] is False
    assert store.heartbeat(LAB) is True                        # a dead watcher's pointer may be taken
    assert store.current_lab()["pid"] == os.getpid()


def test_heartbeat_does_not_clobber_another_lab_or_watcher(store, monkeypatch):
    assert store.heartbeat(LAB) is False                       # no pointer
    store.set_current_lab("f" * 16, "other.pkt", None)
    assert store.heartbeat(LAB) is False
    assert store.current_lab()["lab_id"] == "f" * 16
    store.set_current_lab(LAB, "x.pkt", 424242)
    monkeypatch.setattr(store_mod, "_pid_alive", lambda pid: True)
    assert store.heartbeat(LAB) is False
    assert store.current_lab()["pid"] == 424242


def test_pointer_is_written_atomically_and_privately(store):
    store.set_current_lab(LAB, "x.pkt", None)
    names = sorted(p.name for p in store.root.iterdir())
    assert "current-lab.json" in names and not [n for n in names if n.endswith(".tmp")]
    if POSIX:
        assert stat.S_IMODE((store.root / "current-lab.json").stat().st_mode) == 0o600


@pytest.mark.parametrize("junk", ["", "{", "[]", '{"lab_id": "../../x"}', '{"lab_id": 5}'])
def test_damaged_pointer_reads_as_none(store, junk):
    store.set_current_lab(LAB, "x.pkt", None)
    (store.root / "current-lab.json").write_text(junk, encoding="utf-8")
    assert store.current_lab() is None


@pytest.mark.parametrize("bad", ["../x", "ABCDEF0123456789", "", "0123"])
def test_pointer_lab_ids_are_validated(store, bad):
    with pytest.raises(StoreError):
        store.set_current_lab(bad, None, None)


# --- tolerant timeline (defect 9) -------------------------------------------------------

def test_damaged_timeline_lines_are_skipped_and_counted(store):
    store.append_timeline(LAB, {"kind": "baseline", "n": 1})
    path = store.lab_dir(LAB) / "timeline.jsonl"
    with open(path, "ab") as f:
        f.write(b"not json\n\xff\xfe\n[1, 2]\n")
    store.append_timeline(LAB, {"kind": "change", "n": 2})
    with open(path, "ab") as f:
        f.write(b'{"kind": "to')                             # torn by a crash: not damage
    # a damaged line stays as a placeholder so every later entry keeps its number
    assert [e.get("n") for e in store.timeline(LAB)] == [1, None, None, None, 2]
    assert store.timeline_damaged(LAB) == 3


def test_clean_timeline_has_no_damage(store):
    assert store.timeline(LAB) == [] and store.timeline_damaged(LAB) == 0
    store.append_timeline(LAB, {"kind": "baseline"})
    assert store.timeline_damaged(LAB) == 0


def test_timeline_that_is_all_binary_does_not_raise(store):
    store.append_timeline(LAB, {"kind": "baseline"})
    (store.lab_dir(LAB) / "timeline.jsonl").write_bytes(b"\x00\xff\n\xfe\n")
    assert [e["kind"] for e in store.timeline(LAB)] == ["damaged"] * 2 and store.timeline_damaged(LAB) == 2


# --- save points (defect 10) ------------------------------------------------------------

def test_names_in_the_same_second_never_overwrite(store):
    lab = store.lab_for(["k1"], ["R1"])
    names = [store.save_checkpoint(lab, str(i).encode(), reason="r", at="2026-12-01T10:00:00Z", devices={})["name"]
             for i in range(4)]
    assert names == ["20261201T100000Z", "20261201T100000Z-1", "20261201T100000Z-2", "20261201T100000Z-3"]
    assert [store.checkpoint_bytes(lab, n) for n in names] == [b"0", b"1", b"2", b"3"]


def test_concurrent_save_points_in_one_second_all_survive(store):
    lab = store.lab_for(["k1"], ["R1"])
    out, errors = [], []

    def worker(i):
        try:
            out.append(store.save_checkpoint(lab, f"d{i}".encode(), reason="r", at="2026-12-01T10:00:00Z",
                                             devices={}))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len({m["name"] for m in out}) == 8
    assert sorted(store.checkpoint_bytes(lab, m["name"]) for m in out) == sorted(f"d{i}".encode() for i in range(8))


def test_a_name_whose_manifest_survived_is_not_reused(store):
    lab = store.lab_for(["k1"], ["R1"])
    m = store.save_checkpoint(lab, b"1", reason="r", at="2026-12-01T10:00:00Z", devices={})
    (store.lab_dir(lab) / "checkpoints" / f"{m['name']}.pkt").unlink()
    m2 = store.save_checkpoint(lab, b"2", reason="r", at="2026-12-01T10:00:00Z", devices={})
    assert m2["name"] != m["name"]


def test_protected_save_points_are_never_pruned(store):
    lab = store.lab_for(["k1"], ["R1"])
    store.save_checkpoint(lab, b"s", reason="at start", at="2026-12-01T08:00:00Z", devices={}, keep=1)
    store.save_checkpoint(lab, b"m", reason="saved by you", at="2026-12-01T08:00:01Z", devices={}, keep=1)
    store.save_checkpoint(lab, b"l", reason="before rewind", at="2026-12-01T08:00:02Z", devices={},
                          label="before lab 2", keep=1)
    for s in range(3, 9):
        store.save_checkpoint(lab, b"x", reason="change", at=f"2026-12-01T08:00:0{s}Z", devices={}, keep=1)
    names = [c["name"] for c in store.checkpoints(lab)]
    assert names == ["20261201T080000Z", "20261201T080001Z", "20261201T080002Z", "20261201T080008Z"]


def test_pruning_rule_for_ordinary_points_is_unchanged(store):
    lab = store.lab_for(["k1"], ["R1"])
    store.save_checkpoint(lab, b"s", reason="at start", at="2026-12-01T07:00:00Z", devices={}, keep=2)
    for h in (8, 9):
        for m in (0, 20, 40):
            store.save_checkpoint(lab, b"x", reason="r", at=f"2026-12-01T{h:02d}:{m:02d}:00Z", devices={}, keep=2)
    names = [c["name"] for c in store.checkpoints(lab)]
    assert names == ["20261201T070000Z", "20261201T084000Z", "20261201T092000Z", "20261201T094000Z"]


def test_manifest_has_the_0_3_keys(store):
    lab = store.lab_for(["k1"], ["R1"])
    m = store.save_checkpoint(lab, b"x", reason="saved by you", at="2026-12-01T10:00:00Z", devices={"R1": "a" * 64},
                              label="  vlan done ", active_file="/Users/a b/lab.pkt", device_keys=["k2", "k1", "k1"],
                              facts_ids={"k2": "b" * 64}, topo_id="c" * 64)
    assert m["label"] == "vlan done" and m["active_file"] == "/Users/a b/lab.pkt"
    assert m["device_keys"] == ["k1", "k2"] and m["facts_ids"] == {"k2": "b" * 64} and m["topo_id"] == "c" * 64
    assert store.checkpoints(lab)[0] == m
    plain = store.save_checkpoint(lab, b"y", reason="r", at="2026-12-01T10:00:01Z", devices={})
    assert plain["label"] is None and plain["topo_id"] is None and plain["device_keys"] == []


@pytest.mark.parametrize("label", ["", "   ", "x" * 65, "bad\nname", "tab\there"])
def test_bad_labels_are_refused(store, label):
    lab = store.lab_for(["k1"], ["R1"])
    with pytest.raises(StoreError):
        store.save_checkpoint(lab, b"x", reason="r", at="2026-12-01T10:00:00Z", devices={}, label=label)
    assert store.checkpoints(lab) == []


@pytest.mark.parametrize("at", ["2026-12-01 10:00:00", "../../x", "2026-12-01T10:00:00.5Z"])
def test_bad_save_point_times_are_refused(store, at):
    lab = store.lab_for(["k1"], ["R1"])
    with pytest.raises(StoreError):
        store.save_checkpoint(lab, b"x", reason="r", at=at, devices={})


def test_failed_write_leaves_no_half_save_point(store, monkeypatch):
    lab = store.lab_for(["k1"], ["R1"])

    def boom(self, path, text):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(SnapshotStore, "_write_atomic", boom)
    with pytest.raises(OSError):
        store.save_checkpoint(lab, b"x", reason="r", at="2026-12-01T10:00:00Z", devices={})
    monkeypatch.undo()
    assert list((store.lab_dir(lab) / "checkpoints").iterdir()) == []


# --- Windows (defect 18) ----------------------------------------------------------------

@pytest.fixture
def as_windows(monkeypatch):
    """Take the Windows code paths on any OS (msvcrt itself only exists on Windows)."""
    import contextlib
    monkeypatch.setattr(store_mod, "_POSIX", False)
    monkeypatch.setattr(store_mod, "_file_lock", lambda f: contextlib.nullcontext())

def test_readers_retry_a_windows_sharing_violation(store, monkeypatch):
    store.append_timeline(LAB, {"kind": "baseline"})
    monkeypatch.setattr(store_mod, "_POSIX", False)
    monkeypatch.setattr(store_mod.time, "sleep", lambda s: None)
    real = Path.read_bytes
    fails = {"n": 3}

    def flaky(self):
        if self.name == "timeline.jsonl" and fails["n"]:
            fails["n"] -= 1
            raise PermissionError(13, "The process cannot access the file")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", flaky)
    assert store.timeline(LAB) == [{"kind": "baseline"}]
    assert fails["n"] == 0


def test_posix_does_not_hide_a_permission_error(store, monkeypatch):
    store.append_timeline(LAB, {"kind": "baseline"})
    monkeypatch.setattr(store_mod, "_POSIX", True)

    def denied(self):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(Path, "read_bytes", denied)
    with pytest.raises(PermissionError):
        store.timeline(LAB)


def test_windows_privacy_result_is_remembered(tmp_path, monkeypatch, as_windows):
    calls = []
    monkeypatch.setattr(store_mod, "_windows_make_private", lambda root: calls.append(root) or True)
    root = tmp_path / "state"
    s = SnapshotStore(root)
    assert s.private is None                                  # nothing on disk yet
    s.save(fsnap())
    assert s.private is True
    assert SnapshotStore(root).private is True                # `status` in a later run
    SnapshotStore(root).save(fsnap(at="2026-12-01T11:00:00Z"))
    assert len(calls) == 1                                    # icacls once per store


def test_windows_failed_privacy_is_remembered_too(tmp_path, monkeypatch, as_windows):
    monkeypatch.setattr(store_mod, "_windows_make_private", lambda root: False)
    root = tmp_path / "state"
    SnapshotStore(root).save(fsnap())
    assert SnapshotStore(root).private is False


def test_windows_02_store_gets_its_privacy_checked_once(tmp_path, monkeypatch):
    root = tmp_path / "state"
    SnapshotStore(root).save(fsnap())                          # created as before (marker, no privacy.json)
    (root / "privacy.json").unlink(missing_ok=True)
    as_windows_now(monkeypatch)
    monkeypatch.setattr(store_mod, "_windows_make_private", lambda r: True)
    assert SnapshotStore(root).private is None
    s = SnapshotStore(root)
    s.save(fsnap(at="2026-12-01T11:00:00Z"))
    assert SnapshotStore(root).private is True


def as_windows_now(monkeypatch):
    import contextlib
    monkeypatch.setattr(store_mod, "_POSIX", False)
    monkeypatch.setattr(store_mod, "_file_lock", lambda f: contextlib.nullcontext())


def test_posix_store_writes_no_privacy_file(store):
    if not POSIX:
        pytest.skip("POSIX")
    store.save(fsnap())
    assert not (store.root / "privacy.json").exists() and store.private is True


# --- forget and has_space ---------------------------------------------------------------

def test_forget_removes_the_lab_and_keeps_shared_devices(store):
    shared = new_snapshot("hostname R1\n", (), DeviceIdentity("2911", "SHARED", "R1"), source="t")
    only = new_snapshot("hostname R2\n", (), DeviceIdentity("2911", "ONLY", "R2"), source="t")
    elsewhere = new_snapshot("hostname R3\n", (), DeviceIdentity("2911", "OTHER", "R3"), source="t")
    loose = new_snapshot("hostname R9\n", (), DeviceIdentity("2911", "LOOSE", "R9"), source="t")
    for s in (shared, only, elsewhere, loose):
        store.save(s)
    ks, ko, ke = (device_key(s.identity) for s in (shared, only, elsewhere))
    lab = store.lab_for([ks, ko], ["R1", "R2"])
    other = store.lab_for([ke], ["R3"])
    store.append_timeline(other, {"kind": "baseline", "key": ks})          # R1 also seen in the other lab
    store.append_timeline(lab, {"kind": "baseline", "key": ko})
    store.append_console(lab, [{"at": "2026-12-01T10:00:00Z", "device": "R1", "text": "x"}])
    store.save_checkpoint(lab, b"x", reason="at start", at="2026-12-01T10:00:00Z", devices={})
    store.save_topology(lab, TOPO)
    store.set_current_lab(lab, "x.pkt", None)

    assert store.forget(lab) == {"lab": True, "devices": 1}
    assert not store.lab_dir(lab).exists()
    assert store.current_lab() is None
    assert store.history(only.identity) == []
    assert [h.snapshot_id for h in store.history(shared.identity)] == [shared.id]
    assert store.history(elsewhere.identity) and store.history(loose.identity)
    assert store.timeline(other) == [{"kind": "baseline", "key": ks}]


def test_forget_keeps_a_pointer_to_another_lab(store):
    lab = store.lab_for(["k1"], ["R1"])
    store.set_current_lab("f" * 16, None, None)
    store.forget(lab)
    assert store.current_lab()["lab_id"] == "f" * 16


def test_forget_of_an_unknown_lab_is_harmless(store):
    assert store.forget(LAB) == {"lab": False, "devices": 0}


def test_forget_refuses_while_the_lab_is_watched(store):
    from ciscopktrewind.store import BusyError
    lab = store.lab_for(["k1"], ["R1"])
    with store.lock(lab, "watch"):
        with pytest.raises(BusyError):
            store.forget(lab)
    assert store.forget(lab)["lab"] is True


def test_forget_validates_the_lab_id(store):
    with pytest.raises(StoreError):
        store.forget("../../etc")


def test_has_space(store, monkeypatch):
    assert store.has_space(1) is True                          # root doesn't exist yet: its parent counts
    assert store.has_space(10 ** 18) is False
    monkeypatch.setattr(shutil, "disk_usage", lambda p: (_ for _ in ()).throw(OSError("no")))
    assert store.has_space(10 ** 18) is True                   # unknown: don't block


# --- review fixes (2026-12-01) ----------------------------------------------------------

def _dev(store, serial):
    s = new_snapshot(f"hostname {serial}\n", (), DeviceIdentity("2911", serial, serial), source="t")
    store.save(s)
    return s, device_key(s.identity)


def test_forget_holds_both_locks_while_deleting(store, monkeypatch):
    from ciscopktrewind.store import BusyError
    lab = store.lab_for(["k1"], ["R1"])
    store.append_timeline(lab, {"kind": "baseline"})
    seen = []
    real = SnapshotStore._remove

    def spy(self, path):
        for kind in ("op", "watch"):
            with pytest.raises(BusyError):                  # a `start` arriving now is refused
                with store.lock(lab, kind):
                    pass
        seen.append(path.name)
        return real(self, path)
    monkeypatch.setattr(SnapshotStore, "_remove", spy)
    store.forget(lab)
    assert "timeline.jsonl" in seen and "locks" not in seen
    assert not store.lab_dir(lab).exists()


def test_forget_keeps_devices_in_another_labs_save_points(store):
    a, ka = _dev(store, "A")
    b, kb = _dev(store, "B")
    c, kc = _dev(store, "C")
    lab = store.lab_for([ka, kb, kc], ["A", "B", "C"])
    other = store.lab_for(["f" * 32], ["Z"])
    store.save_checkpoint(other, b"x", reason="r", at="2026-12-01T10:00:00Z", devices={"A": a.id})
    store.save_checkpoint(other, b"y", reason="r", at="2026-12-01T10:00:01Z", devices={},
                          device_keys=[kb], facts_ids={"e" * 32: "d" * 64})
    assert store.forget(lab) == {"lab": True, "devices": 1}
    assert store.history(a.identity) and store.history(b.identity)
    assert store.history(c.identity) == []


def test_forget_keeps_devices_when_facts_ids_name_them(store):
    a, ka = _dev(store, "A")
    lab = store.lab_for([ka], ["A"])
    other = store.lab_for(["f" * 32], ["Z"])
    store.save_checkpoint(other, b"x", reason="r", at="2026-12-01T10:00:00Z", devices={}, facts_ids={ka: a.id})
    assert store.forget(lab)["devices"] == 0 and store.history(a.identity)


def test_forget_keeps_every_device_if_another_lab_has_a_keyless_timeline(store):
    a, ka = _dev(store, "A")
    lab = store.lab_for([ka], ["A"])
    old = store.lab_for(["f" * 32], ["Z"])
    store.append_timeline(old, {"kind": "change", "device": "A", "from": a.id, "to": a.id})   # 0.1 entry
    assert store.forget(lab) == {"lab": True, "devices": 0}
    assert store.history(a.identity)


def test_forget_keeps_every_device_if_another_lab_is_unreadable(store):
    a, ka = _dev(store, "A")
    lab = store.lab_for([ka], ["A"])
    old = store.lab_for(["f" * 32], ["Z"])
    (store.lab_dir(old) / "lab.json").write_text("{", encoding="utf-8")
    assert store.forget(lab)["devices"] == 0


def test_forget_raises_if_a_folder_will_not_go(store, monkeypatch):
    a, ka = _dev(store, "A")
    lab = store.lab_for([ka], ["A"])
    monkeypatch.setattr(store_mod, "_rmtree", lambda path: None)     # every delete "fails" silently
    with pytest.raises(StoreError):
        store.forget(lab)
    monkeypatch.undo()
    assert not list((store.lab_dir(lab) / "locks").glob("*.lock"))   # locks released on the way out


def test_forget_leaves_a_lock_taken_right_after(store, monkeypatch):
    import contextlib
    lab = store.lab_for(["k1"], ["R1"])
    real = SnapshotStore.lock

    @contextlib.contextmanager
    def lock(self, lab_id, kind):
        with real(self, lab_id, kind) as h:
            yield h
        if kind == "op":    # forget just let go: a `start` takes the watch lock before the folder goes
            (store.lab_dir(lab) / "locks" / "watch.lock").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(SnapshotStore, "lock", lock)
    store.forget(lab)
    assert (store.lab_dir(lab) / "locks" / "watch.lock").exists()
    assert not (store.lab_dir(lab) / "lab.json").exists()


def test_pointer_heartbeat_does_not_lose_a_concurrent_switch(store, monkeypatch):
    """heartbeat reads lab A, set_current_lab(B) runs, heartbeat writes: B must win."""
    store.set_current_lab(LAB, "a.pkt", os.getpid())
    reading, release = threading.Event(), threading.Event()
    real = SnapshotStore._read_pointer

    def slow_read(self):
        out = real(self)
        if threading.current_thread().name == "hb":
            reading.set()
            release.wait(5)
        return out
    monkeypatch.setattr(SnapshotStore, "_read_pointer", slow_read)
    hb = threading.Thread(target=store.heartbeat, args=(LAB,), name="hb")
    hb.start()
    reading.wait(5)
    switch = threading.Thread(target=store.set_current_lab, args=("f" * 16, "b.pkt", None))
    switch.start()
    switch.join(0.2)
    release.set()
    hb.join(5)
    switch.join(5)
    assert store.current_lab()["lab_id"] == "f" * 16
    assert not (store.root / "current-lab.json.lock").exists()


def test_a_crashed_pointer_mutex_is_cleared(store):
    store.set_current_lab(LAB, None, None)
    m = store.root / "current-lab.json.lock"
    m.write_text("", encoding="utf-8")
    t = store_mod._now() - 60
    os.utime(m, (t, t))
    store.set_current_lab("f" * 16, None, None)
    assert store.current_lab()["lab_id"] == "f" * 16


@pytest.mark.parametrize("bad", [
    Topology(devices=(TopoDevice("a" * 32, 5, "2911", "S", 0, 0.0, 0.0, True),), links=()),
    Topology(devices=(TopoDevice("a" * 32, "R1", "2911", "S", "router", 0.0, 0.0, True),), links=()),
    Topology(devices=(TopoDevice("a" * 32, "R1", "2911", "S", 0, 0.0, 0.0, "yes"),), links=()),
    Topology(devices=(TopoDevice("a" * 32, "R1", "2911", "S", 0, "x", 0.0, True),), links=()),
    Topology(devices=(), links=(TopoLink("a", "p", "b", "q", 8100),)),
])
def test_save_topology_refuses_bad_types_before_writing(store, bad):
    with pytest.raises(StoreError):
        store.save_topology(LAB, bad)
    tdir = store.lab_dir(LAB) / "topology"
    assert not tdir.exists() or list(tdir.iterdir()) == []


def test_history_skips_damaged_lines(store):
    s = fsnap()
    store.save(s)
    hist = next(store.root.rglob("history.jsonl"))
    with open(hist, "ab") as f:
        f.write(b"garbage\n\xff\xfe\n" + b"[" * 100000 + b"\n" + b'{"snapshot_id": "zz"}\n')
    store.save(fsnap(at="2026-12-01T12:00:00Z"))
    assert [h.taken_at for h in store.history(PC)] == ["2026-12-01T10:00:00Z", "2026-12-01T12:00:00Z"]
    assert store.latest(PC).taken_at == "2026-12-01T12:00:00Z"


def test_timeline_survives_deeply_nested_json(store):
    store.append_timeline(LAB, {"kind": "baseline"})
    with open(store.lab_dir(LAB) / "timeline.jsonl", "ab") as f:
        f.write(b"[" * 100000 + b"\n" + b'{"a":' * 100000 + b"\n")
    assert store.timeline(LAB) == [{"kind": "baseline"}, {"kind": "damaged"}, {"kind": "damaged"}]
    assert store.timeline_damaged(LAB) == 2


def test_at_start_points_are_capped_at_ten(store):
    lab = store.lab_for(["k1"], ["R1"])
    for i in range(14):
        store.save_checkpoint(lab, b"s", reason="at start", at=f"2026-12-01T08:{i:02d}:00Z", devices={})
    store.save_checkpoint(lab, b"m", reason="saved by you", at="2026-12-01T07:00:00Z", devices={})
    store.save_checkpoint(lab, b"l", reason="at start", at="2026-12-01T07:00:01Z", devices={}, label="first")
    for i in range(30):
        store.save_checkpoint(lab, b"m", reason="saved by you", at=f"2026-12-01T09:{i:02d}:00Z", devices={})
    pts = store.checkpoints(lab)
    starts = [c["name"] for c in pts if c["reason"] == "at start" and not c["label"]]
    assert starts == [f"20261201T08{i:02d}00Z" for i in range(4, 14)]
    assert "20261201T070001Z" in [c["name"] for c in pts]                  # labelled: kept
    assert len([c for c in pts if c["reason"] == "saved by you"]) == 31     # unlimited
