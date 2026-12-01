"""Second review round, group setup: manual install, other builds, selftest on activities, Windows stop."""

import errno
from pathlib import Path

from ciscopktrewind import codes, daemon

from test_k_selftest import FakeLab, go as selftest_go
from test_k_setup import GOOD, go, pt

import pytest

from ciscopktrewind import pt_setup


@pytest.fixture(autouse=True)
def _pin_extension(monkeypatch):
    monkeypatch.setitem(pt_setup.EXTENSION, "sha256", pt_setup.sha256(GOOD))


def blocked_write(target, data):
    raise OSError(errno.EPERM, "Operation not permitted")


def test_hand_installed_extension_is_found_by_connecting(tmp_path):
    p = pt(tmp_path, "9.0")
    code, text, asked = go([p], connect=lambda: ["R1"], downloads=tmp_path / "dl", write=blocked_write)
    assert code == 0 and "Connected" in text and "added by hand" in text
    assert not (tmp_path / "dl").exists()


def test_blocked_install_and_no_connection_still_prints_the_manual_steps(tmp_path):
    p = pt(tmp_path, "9.0")
    code, text, _ = go([p], connect=lambda: (_ for _ in ()).throw(RuntimeError("no")),
                       downloads=tmp_path / "dl", write=blocked_write)
    assert code == 1 and "Configure PT Script Modules" in text


def test_yes_never_replaces_a_different_build_without_repair(tmp_path):
    other = b"newer build for another tool"
    p = pt(tmp_path, "9.0", ext=other)
    code, text, asked = go([p], assume_yes=True)
    f = p.extensions_dir / "MCPControlCenter" / "MCPControlCenter.pts"
    assert f.read_bytes() == other and "Kept yours" in text


def test_repair_names_and_keeps_the_different_build(tmp_path):
    other = b"newer build for another tool"
    p = pt(tmp_path, "9.0", ext=other)
    code, text, _ = go([p], assume_yes=True, repair=True)
    d = p.extensions_dir / "MCPControlCenter"
    assert (d / "MCPControlCenter.pts").read_bytes() == GOOD
    assert (d / "MCPControlCenter.pts.bak").read_bytes() == other
    assert "different build" in text and "MCPControlCenter.pts.bak" in text


def test_other_copy_with_a_different_build_is_warned_and_skipped_under_yes(tmp_path):
    other = b"newer"
    a, b = pt(tmp_path, "9.0", ext=GOOD), pt(tmp_path, "8.2", ext=other)
    code, text, asked = go([a, b], assume_yes=True)
    assert (b.extensions_dir / "MCPControlCenter" / "MCPControlCenter.pts").read_bytes() == other
    code, text, asked = go([a, b], answers=[True])
    assert any("different build" in q and "answer no" in q for q in asked)


def test_selftest_refuses_an_activity_by_extension(tmp_path):
    lab = FakeLab()
    lab.active_file = lambda: "/Users/a/exam.pka"
    code, text, _, _ = selftest_go(tmp_path, lab)
    assert code == codes.REFUSED and "activity" in text and "changed nothing" in text
    assert lab.ops == [] and lab.added == 0 and "ciscopktrewind rewind" not in text


def test_selftest_refuses_an_activity_by_mode(tmp_path):
    lab = FakeLab()
    lab.modes = lambda: {"activity": True}
    code, text, _, _ = selftest_go(tmp_path, lab)
    assert code == codes.REFUSED and lab.ops == [] and lab.added == 0


def test_windows_stop_uses_a_stop_file_before_force(tmp_path, monkeypatch):
    monkeypatch.setattr(daemon, "_WINDOWS", True)
    monkeypatch.setattr(daemon.tempfile, "gettempdir", lambda: str(tmp_path))
    calls = []
    seen_file = []

    def run(a, **k):
        calls.append(a)
        seen_file.append(daemon.stop_file(4242).exists())
    gone = {"v": False}

    def is_gone():
        # the watcher notices the stop file and exits
        if daemon.stop_file(4242).exists():
            gone["v"] = True
        return gone["v"]
    assert daemon.terminate(4242, is_gone, timeout=0.1, run=run, sleep=lambda s: None)
    assert seen_file[0] is True
    assert all("/F" not in c for c in calls)


def test_windows_command_runs_the_stop_file_wrapper(monkeypatch):
    monkeypatch.setattr(daemon, "_WINDOWS", True)
    cmd = daemon.command(1.0, Path("w.log"))
    assert cmd[1:3] == ["-m", "ciscopktrewind.daemon"] and "start" in cmd


def test_stop_file_watcher_interrupts_main(tmp_path):
    f = tmp_path / "s"
    hit = []
    t = daemon._watch_stop_file(f, lambda: hit.append(1), poll=0.01)
    f.write_text("x")
    t.join(2)
    assert hit == [1] and not f.exists()
