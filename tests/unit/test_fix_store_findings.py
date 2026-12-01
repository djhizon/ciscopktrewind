"""Fixes in store.py found by review: pointer mutex, binary appends, prune, watch lock
staleness, icacls decoding, timeline numbering, notes in stored canvases."""

import json
import os
import subprocess
import threading
import time

import pytest

import ciscopktrewind.store as store_mod
from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import TopoDevice, TopoNote, Topology

LAB = "0123456789abcdef"


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def _naive_break_lock(self, path, seen, info, stale_after=None):
    """The old check-then-unlink breaker: judges the file stale, then unlinks by name."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return
    age = time.time() - st.st_mtime
    if stale_after is not None and not (age > stale_after or age < -store_mod.CLOCK_SKEW):
        return
    _RACE_HOOK()                                     # the window between check and unlink
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


_RACE_HOOK = lambda: None


def _drive_stale_break_race(store, monkeypatch, breaker):
    """Deterministic race. A stale lock is on disk. Breaker X judges it stale and, in the
    window before it removes anything, breaker Y breaks it and takes a fresh lock. Returns
    True if X then removed Y's fresh lock (two holders possible)."""
    global _RACE_HOOK
    lock = store.root / store_mod.POINTER_LOCK
    store._claimed()
    lock.write_text("crashed")
    old = time.time() - 60
    os.utime(lock, (old, old))
    seen = os.stat(lock)
    monkeypatch.setattr(type(store), "_break_lock", breaker)
    fresh = b"Y-fresh-lock"

    def y_acts():                                     # Y wins the race inside X's window
        if lock.exists() and lock.read_bytes() == b"crashed":
            lock.unlink()
            lock.write_bytes(fresh)

    if breaker is _naive_break_lock:
        _RACE_HOOK = y_acts
        try:
            store._break_lock(lock, seen, None, stale_after=5.0)
        finally:
            _RACE_HOOK = lambda: None
    else:
        # the real breaker re-checks inode/mtime/size inside its own exclusive breaker file:
        # Y replaces the lock before X's re-check, X must leave it alone
        y_acts()
        store._break_lock(lock, seen, None, stale_after=5.0)
    return not lock.exists() or lock.read_bytes() != fresh


def test_race_driver_detects_the_naive_breaker(store, monkeypatch):
    """Guards the test below: against a check-then-unlink breaker the race is detected."""
    assert _drive_stale_break_race(store, monkeypatch, _naive_break_lock) is True


def test_pointer_mutex_stale_lock_never_lets_two_in(store, monkeypatch):
    real = store_mod.SnapshotStore._break_lock
    assert _drive_stale_break_race(store, monkeypatch, real) is False
    # and the lock is still usable, with real threads on top of a stale lock
    monkeypatch.undo()
    lock = store.root / store_mod.POINTER_LOCK
    lock.unlink(missing_ok=True)
    lock.write_text("crashed")
    old = time.time() - 60
    os.utime(lock, (old, old))
    state = {"inside": 0, "max": 0, "n": 0}

    def work():
        for _ in range(40):
            with store._pointer_mutex():
                state["inside"] += 1
                state["max"] = max(state["max"], state["inside"])
                v = state["n"]
                time.sleep(0.0005)
                state["n"] = v + 1
                state["inside"] -= 1

    threads = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert state["max"] == 1 and state["n"] == 160


def _delete_pending_on_open(monkeypatch, name, times):
    """Windows: O_EXCL on a name whose old file is still being deleted (someone had it open)
    fails with PermissionError (EACCES), not FileExistsError. Simulate it `times` times."""
    real = os.open
    left = {"n": times}

    def fake(path, flags, *a, **k):
        if os.path.basename(path) == name and flags & os.O_EXCL and left["n"]:
            left["n"] -= 1
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, flags, *a, **k)

    monkeypatch.setattr(store_mod.os, "open", fake)
    return left


def test_pointer_mutex_waits_out_a_windows_delete_pending_lock(store, monkeypatch):
    monkeypatch.setattr(store_mod, "_POSIX", False)
    left = _delete_pending_on_open(monkeypatch, store_mod.POINTER_LOCK, 3)
    with store._pointer_mutex():
        pass
    assert left["n"] == 0


def test_lab_lock_waits_out_a_windows_delete_pending_lock_and_breaker(store, monkeypatch):
    monkeypatch.setattr(store_mod, "_POSIX", False)
    left = _delete_pending_on_open(monkeypatch, "op.lock", 3)
    with store.lock(LAB, "op"):
        pass
    assert left["n"] == 0
    # a stale lock whose breaker file is being deleted by another process: retried, then broken
    d = store.lab_dir(LAB) / "locks"
    (d / "op.lock").write_text(json.dumps({"pid": 4242, "started": "2026-12-01T10:00:00Z", "kind": "op",
                                           "host": "other-host", "token": "t"}))
    old = time.time() - 60
    os.utime(d / "op.lock", (old, old))
    left = _delete_pending_on_open(monkeypatch, "op.lock.break", 2)
    with store.lock(LAB, "op") as h:
        assert h.holder["pid"] == os.getpid()
    assert left["n"] == 0


@pytest.mark.parametrize("posix", [True, False])
def test_a_real_permission_error_on_a_lock_is_not_swallowed(store, monkeypatch, posix):
    monkeypatch.setattr(store_mod, "_POSIX", posix)
    clock = {"t": 0.0}
    monkeypatch.setattr(store_mod.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(store_mod.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + 1.0))
    _delete_pending_on_open(monkeypatch, store_mod.POINTER_LOCK, 10 ** 6)
    with pytest.raises(PermissionError):
        with store._pointer_mutex():
            pass
    _delete_pending_on_open(monkeypatch, "op.lock", 10 ** 6)
    with pytest.raises(PermissionError):
        with store.lock(LAB, "op"):
            pass


def test_pointer_mutex_release_keeps_someone_elses_lock(store):
    lock = store.root / store_mod.POINTER_LOCK
    with store._pointer_mutex():
        lock.write_bytes(b"someone-else")           # ours was broken and retaken
    assert lock.read_bytes() == b"someone-else"


def test_pointer_mutex_future_mtime_is_stale(store):
    store._claimed()
    lock = store.root / store_mod.POINTER_LOCK
    lock.write_text("x")
    future = time.time() + 3600                      # the clock was set back
    os.utime(lock, (future, future))
    t0 = time.monotonic()
    with store._pointer_mutex():
        pass
    assert time.monotonic() - t0 < 3


def test_appends_open_in_binary_mode(store, monkeypatch):
    seen = []
    real = os.open
    flag = 0x40000000                                # stand-in bit, stripped before the real call
    monkeypatch.setattr(store_mod, "_BINARY", flag)

    def spy(path, flags, *a, **k):
        seen.append(flags)
        return real(path, flags & ~flag, *a, **k)

    monkeypatch.setattr(store_mod.os, "open", spy)
    store.append_timeline(LAB, {"kind": "x"})
    appends = [f for f in seen if f & os.O_APPEND]
    assert appends and all(f & flag for f in appends)


def test_prune_failure_does_not_fail_the_save(store, monkeypatch):
    cdir = store._private_dir(store._lab_write_dir(LAB) / "checkpoints")
    for i in range(5):                               # one hour: only the newest survives a prune
        (cdir / f"20261201T10{i:02d}00Z.pkt").write_bytes(b"x")
        (cdir / f"20261201T10{i:02d}00Z.json").write_text("{}")
    real = store_mod.Path.unlink
    calls = []

    def boom(self, *a, **k):
        if self.parent == cdir:
            calls.append(self.name)
            raise PermissionError("in use")
        return real(self, *a, **k)

    monkeypatch.setattr(store_mod.Path, "unlink", boom)
    store._prune_checkpoints(cdir, 1)                # must not raise
    assert calls, "prune must really have tried to drop something"
    assert (cdir / "20261201T100000Z.pkt").exists()  # the undeletable file is still there


def test_watch_lock_of_reused_pid_is_stale_by_heartbeat_on_windows(store, tmp_path, monkeypatch):
    monkeypatch.setattr(store_mod, "_POSIX", False)
    monkeypatch.setattr(store_mod, "_pid_alive", lambda pid: True)
    path = tmp_path / "watch.lock"
    path.write_text("{}")
    old = time.time() - 10 * store_mod.WATCH_REUSED_PID_STALE
    os.utime(path, (old, old))
    info = {"kind": "watch", "host": store_mod._host(), "pid": 4242, "token": "t"}
    assert store_mod._lock_stale(path, info) is True
    brief = time.time() - 2 * store_mod.OP_LOCAL_STALE   # after sleep: not enough to steal
    os.utime(path, (brief, brief))
    assert store_mod._lock_stale(path, info) is False
    monkeypatch.setattr(store_mod, "_POSIX", True)       # POSIX: a live pid is never stale
    os.utime(path, (old, old))
    assert store_mod._lock_stale(path, info) is False


def test_pointer_mutex_tolerates_small_clock_skew(store):
    lock = store.root / store_mod.POINTER_LOCK
    store._claimed()
    lock.write_text("held")
    ahead = time.time() + 5                          # a share whose clock runs a little ahead
    os.utime(lock, (ahead, ahead))
    seen = os.stat(lock)
    store._break_lock(lock, seen, None, stale_after=5.0)
    assert lock.exists()


def test_icacls_output_is_not_decoded(monkeypatch, tmp_path):
    seen = {}

    def fake(cmd, **kw):
        seen.update(kw)
        raise UnicodeDecodeError("cp1252", b"\x81", 0, 1, "undefined")

    monkeypatch.setenv("USERNAME", "m")
    monkeypatch.setattr(subprocess, "run", fake)
    assert store_mod._windows_make_private(tmp_path) is False
    assert not seen.get("text") and not seen.get("universal_newlines")


def test_damaged_timeline_line_keeps_later_numbers(store):
    ldir = store._lab_write_dir(LAB)
    lines = [json.dumps({"kind": "change", "n": i}) for i in range(1, 4)]
    lines[1] = "{not json"
    (ldir / "timeline.jsonl").write_text("\n".join(lines) + "\n")
    tl = store.timeline(LAB)
    assert len(tl) == 3 and tl[2]["n"] == 3 and tl[1]["kind"] == "damaged"
    assert store.timeline_damaged(LAB) == 1


def _topo(**kw):
    d = TopoDevice("k1", "R1", "2911", "S1", 0, 1.0, 2.0, True, False)
    return Topology(devices=(d,), links=(), **kw)


def test_topology_keeps_notes_and_description(store):
    base = store.save_topology(LAB, _topo())
    with_note = _topo(notes=(TopoNote("{a}", "hello", 3.0, 4.0),), description="lab 1")
    tid = store.save_topology(LAB, with_note)
    assert tid != base
    assert store.load_topology(LAB, tid) == with_note
    other = store.save_topology(LAB, _topo(notes=(TopoNote("{a}", "changed", 3.0, 4.0),), description="lab 1"))
    assert other != tid


def test_topology_without_notes_keeps_its_old_id(store):
    import hashlib
    t = store_mod._topo_to_json(_topo())
    body = json.dumps({"devices": t["devices"], "links": t["links"]}, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"))
    assert t["id"] == hashlib.sha256(("ciscopktrewind topology format 1\n" + body).encode()).hexdigest()
    assert "notes" not in t and "description" not in t


def _replaced_after_judgement(tmp_path):
    """A stale lock is judged (its stat recorded), then replaced by a fresh one before the
    breaker runs: exactly the window a check-then-unlink breaker gets wrong."""
    import os
    import time as _t
    from ciscopktrewind.store import SnapshotStore
    store = SnapshotStore(tmp_path / "st")
    lock = tmp_path / "pointer.lock"
    lock.write_text("old")
    old = _t.time() - 600
    os.utime(lock, (old, old))
    seen = os.stat(lock)                       # the caller's "this is stale" judgement
    fresh = tmp_path / "fresh.tmp"
    fresh.write_text("new holder")
    os.replace(fresh, lock)                    # another process takes the lock (new inode)
    return store, lock, seen


def test_breaker_spares_a_lock_replaced_after_it_was_judged_stale(tmp_path):
    store, lock, seen = _replaced_after_judgement(tmp_path)
    store._break_lock(lock, seen, None, stale_after=5.0)
    assert lock.read_text() == "new holder"    # the new holder's lock survives


def test_the_replacement_race_catches_a_naive_breaker(tmp_path, monkeypatch):
    # Guards the test above: a breaker that trusts the earlier judgement removes the new lock.
    from ciscopktrewind import store as store_mod
    store, lock, seen = _replaced_after_judgement(tmp_path)
    monkeypatch.setattr(store_mod.SnapshotStore, "_break_lock",
                        lambda self, path, seen, info, stale_after=None: store_mod._unlink_retry(path))
    store._break_lock(lock, seen, None, stale_after=5.0)
    assert not lock.exists()
