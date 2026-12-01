"""Package B (0.3): lab locks. One watcher per lab, one mutating operation at a time."""

import json
import os
import subprocess
import sys
import threading
import time

import pytest

import ciscopktrewind.store as store_mod
from ciscopktrewind.store import BusyError, SnapshotStore, StoreError

LAB = "0123456789abcdef"


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def lock_path(store, kind):
    return store.lab_dir(LAB) / "locks" / f"{kind}.lock"


def dead_pid() -> int:
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    return p.pid


@pytest.fixture
def other_pid():
    """A real, live process that isn't us (a foreign lock holder)."""
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        yield p.pid
    finally:
        p.kill()
        p.wait()


def plant(store, kind, pid, age=0.0, host=None, started=None):
    """A lock file as `pid` would have written it. `started` defaults to now: a real holder
    takes its lock after it was created (Windows checks that, to tell a reused pid)."""
    store._private_dir(store._lab_write_dir(LAB) / "locks")
    path = lock_path(store, kind)
    started = store_mod._iso(time.time()) if started is None else started
    path.write_text(json.dumps({"pid": pid, "started": started, "kind": kind,
                                "host": store_mod._host() if host is None else host, "token": "t"}),
                    encoding="utf-8")
    if age:
        t = time.time() - age
        os.utime(path, (t, t))
    return path


@pytest.mark.parametrize("kind", ["watch", "op"])
def test_lock_is_exclusive_and_released(store, kind):
    with store.lock(LAB, kind) as h:
        assert h.holder["pid"] == os.getpid() and h.holder["kind"] == kind
        assert set(h.holder) == {"pid", "started", "kind", "host"}
        assert lock_path(store, kind).is_file()
        with pytest.raises(BusyError) as e:
            with store.lock(LAB, kind):
                pass
        assert e.value.holder["pid"] == os.getpid() and "token" not in e.value.holder
        assert store.lock_holder(LAB, kind)["pid"] == os.getpid()
    assert not lock_path(store, kind).exists()
    assert store.lock_holder(LAB, kind) is None
    with store.lock(LAB, kind):
        pass


def test_watch_and_op_are_independent(store):
    with store.lock(LAB, "watch"), store.lock(LAB, "op"):
        pass


def test_other_labs_are_independent(store):
    with store.lock(LAB, "op"), store.lock("f" * 16, "op"):
        pass


def test_lock_is_released_on_error(store):
    with pytest.raises(RuntimeError):
        with store.lock(LAB, "op"):
            raise RuntimeError("boom")
    assert not lock_path(store, "op").exists()


def test_busy_message_is_plain(store, other_pid):
    started = store_mod._iso(time.time())
    plant(store, "watch", other_pid, started=started)
    with pytest.raises(BusyError) as e:
        with store.lock(LAB, "watch"):
            pass
    assert "watching this lab" in str(e.value) and f"since {started}" in str(e.value)
    assert isinstance(e.value, StoreError)


def test_watch_lock_of_a_dead_process_is_taken_over(store):
    plant(store, "watch", dead_pid())
    with store.lock(LAB, "watch") as h:
        assert h.holder["pid"] == os.getpid()


def test_watch_lock_of_a_live_process_stays_even_without_heartbeat(store, other_pid):
    """A watcher on a laptop that slept is still the watcher."""
    plant(store, "watch", other_pid, age=3600)
    with pytest.raises(BusyError):
        with store.lock(LAB, "watch"):
            pass


def test_watch_lock_of_a_reused_pid_is_taken_over_on_windows(store, other_pid):
    """Windows: a live pid created after the lock was taken is not the holder (pid reused),
    however fresh the heartbeat. On POSIX a live pid keeps its lock (os.kill(pid, 0) probe)."""
    plant(store, "watch", other_pid, started=store_mod._iso(time.time() - 3600))
    if sys.platform == "win32":
        with store.lock(LAB, "watch") as h:
            assert h.holder["pid"] == os.getpid()
    else:
        with pytest.raises(BusyError):
            with store.lock(LAB, "watch"):
                pass


@pytest.mark.parametrize("kind", ["watch", "op"])
def test_windows_staleness_uses_the_holders_creation_time(store, monkeypatch, kind):
    """The Windows branch of _lock_stale, on any OS: creation time decides, not the heartbeat."""
    monkeypatch.setattr(store_mod, "_POSIX", False)
    monkeypatch.setattr(store_mod, "_pid_alive", lambda pid: True)
    started = time.time() - 600
    path = plant(store, kind, 4242, age=3600, started=store_mod._iso(started))
    info = store_mod._read_lock(path)
    monkeypatch.setattr(store_mod, "_windows_process_born", lambda pid: started - 5)   # the holder
    assert store_mod._lock_stale(path, info) is (kind == "op")      # op: 3600 s silent > OP_LOCAL_STALE
    os.utime(path, None)                                             # fresh heartbeat
    assert store_mod._lock_stale(path, info) is False
    monkeypatch.setattr(store_mod, "_windows_process_born", lambda pid: started + 60)  # a newer process
    assert store_mod._lock_stale(path, info) is True
    monkeypatch.setattr(store_mod, "_windows_process_born", lambda pid: None)          # can't tell
    assert store_mod._lock_stale(path, info) is False


def test_windows_process_creation_time(other_pid):
    born = store_mod._windows_process_born(other_pid)
    if sys.platform == "win32":
        assert born is not None and abs(born - time.time()) < 120
        assert store_mod._windows_pid_reused(other_pid, store_mod._iso(time.time())) is False
        assert store_mod._windows_pid_reused(other_pid, store_mod._iso(time.time() - 3600)) is True
    else:
        assert born is None                                    # no kernel32: "can't tell", never a crash


def test_watch_lock_from_another_host_uses_the_heartbeat(store):
    plant(store, "watch", 12345, age=1, host="other-host")
    with pytest.raises(BusyError):
        with store.lock(LAB, "watch"):
            pass
    plant(store, "watch", 12345, age=60, host="other-host")
    with store.lock(LAB, "watch"):
        pass


def test_op_lock_from_another_host_without_heartbeat_for_15s_is_stale(store):
    plant(store, "op", 12345, age=5, host="other-host")
    with pytest.raises(BusyError):
        with store.lock(LAB, "op"):
            pass
    plant(store, "op", 12345, age=16, host="other-host")
    with store.lock(LAB, "op") as h:
        assert h.holder["pid"] == os.getpid()


def test_live_local_op_lock_survives_a_clock_jump(store, other_pid):
    """Same host, live pid: a 15-120 s gap is a clock jump or a stall, not a dead holder."""
    plant(store, "op", other_pid, age=20)
    with pytest.raises(BusyError):
        with store.lock(LAB, "op"):
            pass
    plant(store, "op", other_pid, age=121)
    with store.lock(LAB, "op"):
        pass


@pytest.mark.parametrize("kind", ["watch", "op"])
def test_our_own_pid_without_our_token_is_stale(store, kind):
    """pid reuse: a dead process's lock that happens to carry our pid isn't ours to wait for."""
    plant(store, kind, os.getpid())
    with store.lock(LAB, kind) as h:
        assert h.holder["pid"] == os.getpid()


def test_op_lock_of_a_dead_process_is_stale(store):
    plant(store, "op", dead_pid(), age=1)
    with store.lock(LAB, "op"):
        pass


@pytest.mark.parametrize("junk", ["", "{", '{"pid": "x"}', "[]"])
def test_an_old_garbage_lock_is_taken_over(store, junk):
    path = plant(store, "op", os.getpid())
    path.write_text(junk, encoding="utf-8")
    t = time.time() - 10
    os.utime(path, (t, t))
    with store.lock(LAB, "op"):
        pass


def test_a_held_lock_heartbeats(store, monkeypatch):
    monkeypatch.setattr(store_mod, "LOCK_BEAT", 0.05)
    with store.lock(LAB, "op"):
        path = lock_path(store, "op")
        t = time.time() - 100
        os.utime(path, (t, t))
        deadline = time.time() + 3
        while time.time() - path.stat().st_mtime > 50 and time.time() < deadline:
            time.sleep(0.02)
        assert time.time() - path.stat().st_mtime < 50


def test_a_lock_taken_over_is_noticed_and_not_removed(store, other_pid):
    with store.lock(LAB, "op") as h:
        path = lock_path(store, "op")
        path.unlink()
        plant(store, "op", other_pid)                         # someone else's lock now
        assert h.beat() is False and h.lost is True
    assert path.is_file()                                     # theirs: left in place


def test_one_holder_at_a_time_under_contention(store):
    inside, peak, errors = [0], [0], []
    gate = threading.Lock()

    def worker():
        for _ in range(20):
            try:
                with store.lock(LAB, "op"):
                    with gate:
                        inside[0] += 1
                        peak[0] = max(peak[0], inside[0])
                    time.sleep(0.001)
                    with gate:
                        inside[0] -= 1
            except BusyError:
                time.sleep(0.001)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and peak[0] == 1


def test_bad_kind_and_lab_are_refused(store):
    with pytest.raises(StoreError):
        with store.lock(LAB, "write"):
            pass
    with pytest.raises(StoreError):
        with store.lock("../x", "op"):
            pass


def test_pid_liveness():
    assert store_mod._pid_alive(os.getpid()) is True
    assert store_mod._pid_alive(dead_pid()) is False
    assert store_mod._pid_alive(0) is False and store_mod._pid_alive(-5) is False


def test_windows_liveness_never_raises(monkeypatch):
    # On a non-Windows machine kernel32 is missing: the answer is "can't tell", not a crash.
    if sys.platform == "win32":
        assert store_mod._windows_pid_alive(os.getpid()) is True
        assert store_mod._windows_pid_alive(dead_pid()) is False
    else:
        assert store_mod._windows_pid_alive(os.getpid()) is None


def test_windows_path_never_calls_os_kill(monkeypatch):
    monkeypatch.setattr(store_mod, "_POSIX", False)
    monkeypatch.setattr(store_mod.os, "kill", lambda *a: pytest.fail("os.kill on Windows terminates"))
    monkeypatch.setattr(store_mod, "_windows_pid_alive", lambda pid: None)
    assert store_mod._pid_alive(123456) is None


def test_release_retries_a_windows_sharing_violation(store, monkeypatch):
    monkeypatch.setattr(store_mod, "_POSIX", False)
    monkeypatch.setattr(store_mod.time, "sleep", lambda s: None)
    real = type(lock_path(store, "op")).unlink
    fails = {"n": 2}

    def flaky(self, missing_ok=False):
        if self.name == "op.lock" and fails["n"]:
            fails["n"] -= 1
            raise PermissionError(13, "in use")
        return real(self)
    with store.lock(LAB, "op"):
        monkeypatch.setattr(type(lock_path(store, "op")), "unlink", flaky)
    monkeypatch.undo()
    assert fails["n"] == 0 and not lock_path(store, "op").exists()


def test_a_refreshed_lock_is_not_broken(store, other_pid):
    """The breaker only removes the very file it judged: a lock replaced since is left alone."""
    path = plant(store, "op", 12345, age=60, host="other-host")
    seen = os.stat(path)
    info = store_mod._read_lock(path)
    plant(store, "op", other_pid)                             # replaced by a live holder meanwhile
    store._break_lock(path, seen, info)
    assert store_mod._read_lock(path)["pid"] == other_pid


def test_garbage_lock_being_written_is_not_broken(store):
    path = plant(store, "op", 1)
    path.write_text("", encoding="utf-8")
    t = time.time() - 10
    os.utime(path, (t, t))
    seen = os.stat(path)
    path.write_text("", encoding="utf-8")                     # a new, still empty lock (fresh mtime)
    store._break_lock(path, seen, {})
    assert path.exists()


_WORKER = r"""
import os, sys, time
sys.path[:0] = [{src!r}]
from ciscopktrewind.store import SnapshotStore, BusyError
store = SnapshotStore({root!r})
log = {log!r}
while time.time() < {start}:
    time.sleep(0.001)
got = 0
end = time.time() + 3
while time.time() < end and got < 5:
    try:
        with store.lock({lab!r}, "op"):
            with open(log, "a", encoding="utf-8") as f:
                f.write(f"in {{os.getpid()}}\n")
            time.sleep(0.01)
            with open(log, "a", encoding="utf-8") as f:
                f.write(f"out {{os.getpid()}}\n")
            got += 1
    except BusyError:
        time.sleep(0.002)
"""


@pytest.mark.parametrize("planted", ["garbage", "dead"])
def test_two_processes_never_both_hold_the_lock(store, tmp_path, planted):
    """Several real processes race to take over a planted stale lock, then keep contending."""
    path = plant(store, "op", dead_pid() if planted == "dead" else 1, age=0)
    if planted == "garbage":
        path.write_text("{", encoding="utf-8")
    t = time.time() - 30
    os.utime(path, (t, t))
    log = tmp_path / "log.txt"
    src = str(__import__("pathlib").Path(store_mod.__file__).resolve().parents[1])
    code = _WORKER.format(src=src, root=str(store.root), log=str(log), lab=LAB, start=time.time() + 1.0)
    procs = [subprocess.Popen([sys.executable, "-c", code]) for _ in range(4)]
    for p in procs:
        assert p.wait(timeout=30) == 0
    lines = log.read_text(encoding="utf-8").splitlines()
    assert lines, "nobody got the lock"
    holder = None
    for line in lines:
        what, pid = line.split()
        if what == "in":
            assert holder is None, f"two holders at once: {holder} and {pid}"
            holder = pid
        else:
            assert holder == pid
            holder = None
    assert holder is None
