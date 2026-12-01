import json
import os
import stat
import sys
from pathlib import Path

import pytest

from ciscopktrewind.model import DeviceIdentity, VlanEntry
from ciscopktrewind.normalize import state_digest
from ciscopktrewind.store import (
    CorruptSnapshotError,
    SnapshotStore,
    StoreError,
    default_root,
    new_snapshot,
)

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
ID = DeviceIdentity(model="2911", serial="FTX1524S3Z2-", hostname="R1")
POSIX = sys.platform != "win32"


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def snap(text=R1, vlans=(), at="2026-12-01T10:00:00Z", **kw):
    return new_snapshot(text, vlans, ID, source="test", taken_at=at, **kw)


def test_snapshot_id_is_the_state_digest():
    v = (VlanEntry(10, "STAFF"),)
    s = snap(vlans=v)
    assert s.id == state_digest(R1, v)
    assert s.origin == "captured"


def test_save_load_round_trip(store):
    s = snap(vlans=(VlanEntry(10, "STAFF"),))
    assert store.save(s) is True
    assert store.load(ID, s.id) == s


def test_same_state_is_stored_once_but_seen_twice(store):
    a = snap(at="2026-12-01T10:00:00Z")
    b = snap(at="2026-12-01T10:05:00Z")
    assert store.save(a) is True
    assert store.save(b) is False                     # content already there
    hist = store.history(ID)
    assert [h.snapshot_id for h in hist] == [a.id, a.id]
    assert [h.taken_at for h in hist] == ["2026-12-01T10:00:00Z", "2026-12-01T10:05:00Z"]
    assert len(list(store.root.rglob("snapshots/*.json"))) == 1


def test_history_is_in_order_and_latest_is_last(store):
    first = snap(at="2026-12-01T10:00:00Z")
    second = snap(R1.replace("hostname R1", "hostname R1-B"), at="2026-12-01T10:01:00Z")
    store.save(first)
    store.save(second)
    assert [h.snapshot_id for h in store.history(ID)] == [first.id, second.id]
    assert store.latest(ID).id == second.id


def test_devices_are_kept_apart(store):
    other = DeviceIdentity(model="2960-24TT", serial="FOC0000X1", hostname="SW1")
    store.save(snap())
    assert store.history(other) == []
    assert store.latest(other) is None


def test_hostname_change_is_the_same_device(store):
    store.save(snap())
    renamed = DeviceIdentity(model=ID.model, serial=ID.serial, hostname="CORE-1")
    assert len(store.history(renamed)) == 1


def test_short_id_prefix_resolves(store):
    s = snap()
    store.save(s)
    assert store.resolve(ID, s.id[:8]) == s.id
    with pytest.raises(StoreError):
        store.resolve(ID, s.id[:3])                   # too short to be safe
    with pytest.raises(StoreError):
        store.resolve(ID, "0" * 8 if not s.id.startswith("0" * 8) else "f" * 8)


@pytest.mark.parametrize("bad", ["../../etc/passwd", "..", "/tmp/x", "abc/def", "ABCDEF12", "zz" * 32, ""])
def test_ids_from_outside_are_validated(store, bad):
    store.save(snap())
    with pytest.raises(StoreError):
        store.load(ID, bad)
    with pytest.raises(StoreError):
        store.resolve(ID, bad)


def test_tampered_or_corrupted_file_is_rejected(store):
    s = snap()
    store.save(s)
    path = next(store.root.rglob(f"{s.id}.json"))
    data = json.loads(path.read_text())
    data["config_text"] = data["config_text"].replace("hostname R1", "hostname EVIL")
    path.write_text(json.dumps(data))
    with pytest.raises(CorruptSnapshotError):
        store.load(ID, s.id)


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_permissions_are_private(store):
    store.save(snap())
    for p in [store.root, *store.root.rglob("*")]:
        mode = stat.S_IMODE(p.stat().st_mode)
        assert mode & 0o077 == 0, f"{p} is readable by others: {oct(mode)}"


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_loose_existing_root_is_tightened(tmp_path):
    root = tmp_path / "state"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)
    SnapshotStore(root).save(snap())
    assert stat.S_IMODE(root.stat().st_mode) == 0o700


@pytest.mark.skipif(not POSIX, reason="symlinks")
def test_symlinked_root_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(StoreError):
        SnapshotStore(link).save(snap())


def test_export_is_redacted_by_default(store):
    s = snap()
    store.save(s)
    out = store.export(ID, s.id)
    assert "0822455D0A16" not in out
    assert "hostname R1" in out
    assert "0822455D0A16" in store.export(ID, s.id, redact=False)


def test_import_marks_origin_and_keeps_id_honest(store):
    s = store.import_text(R1, (), ID, source="paste")
    assert s.origin == "imported"
    assert s.id == state_digest(R1, ())
    assert store.load(ID, s.id).origin == "imported"


def test_default_root_respects_env(monkeypatch, tmp_path):
    monkeypatch.delenv("LOCALAPPDATA", raising=False)     # Windows' own location comes first there
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "custom"))
    assert default_root() == tmp_path / "custom"
    monkeypatch.delenv("CISCOPKTREWIND_HOME")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert default_root() == tmp_path / "xdg" / "ciscopktrewind"


def test_windows_uses_localappdata(monkeypatch, tmp_path):
    monkeypatch.delenv("CISCOPKTREWIND_HOME", raising=False)
    monkeypatch.setattr("sys.platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    assert default_root() == tmp_path / "Local" / "ciscopktrewind"


def test_default_root_is_never_the_working_directory(monkeypatch, tmp_path):
    monkeypatch.delenv("CISCOPKTREWIND_HOME", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.chdir(tmp_path)
    assert not str(default_root()).startswith(str(tmp_path))


# --- review findings (2026-12-01) ------------------------------------------------

def test_metadata_edits_are_detected(store):
    s = snap()
    store.save(s)
    path = next(store.root.rglob(f"snapshots/{s.id}.json"))
    data = json.loads(path.read_text())
    data["origin"] = "imported"                    # would skip the import confirmation
    path.write_text(json.dumps(data))
    with pytest.raises(CorruptSnapshotError):
        store.load(ID, s.id)


def test_whitespace_edits_to_stored_text_are_detected(store):
    s = snap()
    store.save(s)
    path = next(store.root.rglob(f"snapshots/{s.id}.json"))
    data = json.loads(path.read_text())
    data["config_text"] = data["config_text"] + "! harmless?\n"
    path.write_text(json.dumps(data))
    with pytest.raises(CorruptSnapshotError):
        store.load(ID, s.id)


@pytest.mark.parametrize("junk", ["[]", "null", '{"format": 1}', "\xff\xfe", '{"format":1,"id":5}'])
def test_malformed_files_raise_the_documented_error(store, junk):
    s = snap()
    store.save(s)
    path = next(store.root.rglob(f"snapshots/{s.id}.json"))
    path.write_bytes(junk.encode("latin-1"))
    with pytest.raises(CorruptSnapshotError):
        store.load(ID, s.id)


def test_save_repairs_a_corrupt_existing_file(store):
    s = snap()
    store.save(s)
    path = next(store.root.rglob(f"snapshots/{s.id}.json"))
    path.write_text("garbage")
    assert store.save(s) is True
    assert store.load(ID, s.id) == s


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_save_tightens_an_existing_loose_file(store):
    s = snap()
    store.save(s)
    path = next(store.root.rglob(f"snapshots/{s.id}.json"))
    os.chmod(path, 0o644)
    store.save(s)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_stale_temp_file_does_not_block_saving(store):
    s = snap()
    store.save(s)
    ddir = next(store.root.glob("devices/*"))
    (ddir / f".device.json.{os.getpid()}.tmp").write_text("left by a crash")
    store.save(snap(at="2026-12-01T11:00:00Z"))


def test_concurrent_saves_do_not_collide(store):
    import threading
    errors = []

    def worker(i):
        try:
            store.save(snap(R1.replace("hostname R1", f"hostname R{i}"), at=f"2026-12-01T10:00:{i:02d}Z"))
        except Exception as exc:          # noqa: BLE001 - collected for the assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(store.history(ID)) == 8


def test_torn_last_history_line_is_tolerated_and_repaired(store):
    store.save(snap())
    hist = next(store.root.rglob("history.jsonl"))
    with open(hist, "a", encoding="utf-8") as f:
        f.write('{"snapshot_id": "ab')                  # crash mid-write
    assert len(store.history(ID)) == 1
    store.save(snap(at="2026-12-01T12:00:00Z"))
    assert len(store.history(ID)) == 2


def test_latest_reports_the_latest_sighting(store):
    store.save(snap(at="2026-12-01T10:00:00Z"))
    store.save(snap(at="2026-12-01T12:00:00Z"))
    assert store.latest(ID).taken_at == "2026-12-01T12:00:00Z"


@pytest.mark.parametrize("env", ["CISCOPKTREWIND_HOME", "XDG_STATE_HOME"])
def test_relative_locations_are_not_used(monkeypatch, tmp_path, env):
    monkeypatch.delenv("CISCOPKTREWIND_HOME", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(env, ".")
    if env == "CISCOPKTREWIND_HOME":
        with pytest.raises(StoreError):
            default_root()
    else:
        assert default_root().is_absolute()
        assert not str(default_root()).startswith(str(tmp_path))


def test_an_unrelated_existing_directory_is_not_taken_over(tmp_path):
    other = tmp_path / "photos"
    other.mkdir()
    (other / "cat.jpg").write_text("meow")
    with pytest.raises(StoreError):
        SnapshotStore(other).save(snap())


@pytest.mark.skipif(not POSIX, reason="symlinks")
def test_symlinked_history_file_is_refused(store, tmp_path):
    store.save(snap())
    hist = next(store.root.rglob("history.jsonl"))
    target = tmp_path / "elsewhere.txt"
    target.write_text("")
    hist.unlink()
    hist.symlink_to(target)
    with pytest.raises(StoreError):
        store.save(snap(at="2026-12-01T13:00:00Z"))
    assert target.read_text() == ""


def test_snapshot_repr_does_not_show_config():
    s = snap()
    assert "0822455D0A16" not in repr(s)


# --- save points ---------------------------------------------------------------------

def test_save_point_round_trip_is_private_and_fingerprinted(store):
    lab = store.lab_for(["k1"], ["R1"])
    m = store.save_checkpoint(lab, b"PKT bytes", reason="at start", at="2026-12-01T10:00:00Z", devices={"R1": "a" * 64})
    assert store.checkpoint_bytes(lab, m["name"]) == b"PKT bytes"
    assert [c["name"] for c in store.checkpoints(lab)] == [m["name"]]
    if POSIX:
        pkt = next(store.root.rglob("checkpoints/*.pkt"))
        assert stat.S_IMODE(pkt.stat().st_mode) & 0o077 == 0


def test_tampered_save_point_is_refused(store):
    lab = store.lab_for(["k1"], ["R1"])
    m = store.save_checkpoint(lab, b"good", reason="x", at="2026-12-01T10:00:00Z", devices={})
    next(store.root.rglob("checkpoints/*.pkt")).write_bytes(b"evil")
    with pytest.raises(CorruptSnapshotError):
        store.checkpoint_bytes(lab, m["name"])


@pytest.mark.parametrize("bad", ["../x", "20261201T100000Z/../../y", "", "latest"])
def test_save_point_names_are_validated(store, bad):
    lab = store.lab_for(["k1"], ["R1"])
    with pytest.raises(StoreError):
        store.checkpoint_bytes(lab, bad)


def test_pruning_keeps_the_newest_and_one_per_older_hour(store):
    lab = store.lab_for(["k1"], ["R1"])
    for h in (8, 9):
        for m in (0, 20, 40):
            store.save_checkpoint(lab, b"x", reason="r", at=f"2026-12-01T{h:02d}:{m:02d}:00Z", devices={}, keep=2)
    names = [c["name"] for c in store.checkpoints(lab)]
    assert names == ["20261201T084000Z", "20261201T092000Z", "20261201T094000Z"]


def test_two_save_points_in_the_same_second_both_kept(store):
    lab = store.lab_for(["k1"], ["R1"])
    a = store.save_checkpoint(lab, b"1", reason="r", at="2026-12-01T10:00:00Z", devices={})
    b = store.save_checkpoint(lab, b"2", reason="r", at="2026-12-01T10:00:00Z", devices={})
    assert a["name"] != b["name"] and store.checkpoint_bytes(lab, b["name"]) == b"2"
