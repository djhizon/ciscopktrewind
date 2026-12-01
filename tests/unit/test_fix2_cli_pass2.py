"""Second review, group "api", pass 2: stop/background, status, setup --file, selftest, --json
envelope and encoding, Ctrl+C/Ctrl+D, redacted errors, non-TTY wording."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest

from ciscopktrewind import api, cli, codes, daemon
from ciscopktrewind import pt_setup, selftest
from ciscopktrewind.store import SnapshotStore, _host
from ciscopktrewind.transports import TransportError

from test_i_api import Lab3, SECRET, factory

pytestmark = pytest.mark.filterwarnings("ignore")


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "state"))
    return SnapshotStore(tmp_path / "state")


def write_lock(store, lab_id, pid, age=0.0):
    store.set_current_lab(lab_id, None, pid)
    path = store.lab_dir(lab_id) / "locks" / "watch.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"pid": pid, "started": "2026-12-01T10:00:00Z", "kind": "watch",
                                "host": _host(), "token": "t"}))
    old = time.time() - age
    os.utime(path, (old, old))
    return path


# --- items 15, 18, 46: stop only signals a verified watcher ----------------------------------


def test_stop_never_signals_an_unrelated_process_that_reused_the_pid(store, monkeypatch):
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        path = write_lock(store, "0123456789abcdef", p.pid)
        sent = []
        monkeypatch.setattr(daemon, "terminate", lambda *a, **k: sent.append(a) or True)
        r = api.stop(store=store)
        assert not sent and p.poll() is None
        assert r.code == codes.NOTHING and r.data["stopped"] is False
        # The leftover lock no longer counts. POSIX deletes it here; Windows already sees the pid
        # was reused (created after the lock) in lock_holder, and the next start replaces the file.
        assert store.lock_holder("0123456789abcdef", "watch") is None
        if sys.platform != "win32":
            assert not path.exists()
    finally:
        p.kill()
        p.wait()


def test_stop_signals_a_local_watcher_even_when_the_hostname_changed(store, monkeypatch):
    path = write_lock(store, "0123456789abcdef", 4242)
    path.write_text(json.dumps({"pid": 4242, "started": "x", "kind": "watch", "host": "old-name", "token": "t"}))
    monkeypatch.setattr(api, "_process_command", lambda pid: "python -m ciscopktrewind start --interval 1")
    monkeypatch.setattr(SnapshotStore, "lock_holder", lambda self, l, k: {"pid": 4242, "host": "old-name"})
    sent = []
    monkeypatch.setattr(daemon, "terminate", lambda pid, gone, **k: sent.append(pid) or True)
    r = api.stop(store=store)
    assert sent == [4242] and r.code == codes.OK


# --- items 16, 44, 47: background start detection ----------------------------------------------


class Proc:
    def __init__(self, pid, code=None):
        self.pid, self.code = pid, code

    def poll(self):
        return self.code


def test_background_start_reports_the_lock_holders_pid_not_the_launchers(store, tmp_path, monkeypatch):
    lab = Lab3(tmp_path / "labs")
    state = {"up": False}
    monkeypatch.setattr(daemon, "spawn", lambda *a, **k: state.update(up=True) or Proc(111))
    monkeypatch.setattr(SnapshotStore, "lock_holder",
                        lambda self, l, k: {"pid": 222, "started": "x", "host": _host()} if state["up"] else None)
    r = api.start_background(store=store, lab_factory=factory(lab), wait=1.0)
    assert r.code == codes.OK and r.data["pid"] == 222


def test_background_start_still_loading_is_not_reported_as_failed(store, tmp_path, monkeypatch):
    lab = Lab3(tmp_path / "labs")
    monkeypatch.setattr(daemon, "spawn", lambda *a, **k: Proc(111))
    monkeypatch.setattr(SnapshotStore, "lock_holder", lambda self, l, k: None)
    r = api.start_background(store=store, lab_factory=factory(lab), wait=0.3)
    assert r.code == codes.OK and r.data["starting"] is True
    assert "stopped right away" not in "\n".join(r.lines) and "still starting" in "\n".join(r.lines)


# --- item 45: a full disk never ends the background watcher ------------------------------------


def test_background_log_swallows_write_errors(tmp_path):
    log = cli._LogFile(tmp_path / "w.log")
    log.write("one\n")
    log._f = type("F", (), {"write": lambda s, t: (_ for _ in ()).throw(OSError(28, "full")),
                            "flush": lambda s: None})()
    assert log.write("two\n") == 4                    # no exception


# --- items 13, 30: --json --------------------------------------------------------------------


def test_save_json_keeps_the_save_point_id(store, tmp_path, monkeypatch, capsys):
    lab = Lab3(tmp_path / "labs")
    monkeypatch.setattr(cli, "_connect_lab", lambda: (lab, lambda: None))
    code = cli.main(["save", "--name", "before vlans", "--json"])
    body = json.loads(capsys.readouterr().out)
    assert code == 0 and body["name"] == "ok" and body["point"].endswith("Z") and body["handle"]


def test_json_output_is_ascii_so_no_console_code_page_can_mangle_it(capsys):
    cli._emit_json(0, {"copy": "C:\\Users\\Jos\u00e9\\lab.pkt"}, [])
    out = capsys.readouterr().out
    assert out.isascii() and json.loads(out)["copy"] == "C:\\Users\\Jos\u00e9\\lab.pkt"


# --- items 19, 24, 34: setup --file; 20, 25, 35: selftest ------------------------------------


def test_setup_takes_file_and_the_staged_diagnosis(monkeypatch):
    seen = {}
    monkeypatch.setattr(pt_setup, "setup", lambda **kw: seen.update(kw) or 0)
    assert cli.main(["setup", "--file", "x.pts"]) == 0
    assert seen["file"] == "x.pts" and seen["diagnose"] is pt_setup.default_diagnose
    assert seen["running"] is pt_setup.pt_running
    seen.clear()
    assert cli.main(["setup", "--file", "y.pts", "--json"]) == 0
    assert seen["file"] == "y.pts" and seen["diagnose"] is pt_setup.default_diagnose


def test_selftest_subcommand_runs_selftest_with_the_cli_lab_identity(monkeypatch):
    seen = {}

    def fake(*a, **kw):
        seen.update(kw)
        return codes.UNREACHABLE, "report"
    monkeypatch.setattr(selftest, "run", fake)
    assert cli.main(["selftest"]) == codes.UNREACHABLE
    assert seen["lab_id_for"] is api.resolve_lab and seen["diagnose"] is pt_setup.default_diagnose


# --- items 21, 26: status uses the staged report -----------------------------------------------


def test_status_names_the_cause_and_lists_packet_tracer_copies(store):
    def names():
        raise TransportError("no answer")
    r = api.status(store=store, names=names, diagnose=lambda running: "Packet Tracer isn't running.",
                   running=lambda: False)
    text = "\n".join(r.lines)
    assert "Packet Tracer isn't running." in text and "ciscopktrewind setup" in text
    assert r.data["connected"] is False and "packet_tracer" in r.data and "pt_updated" in r.data


# --- item 28: Ctrl+C / Ctrl+D --------------------------------------------------------------------


def test_eof_at_a_prompt_means_no(monkeypatch):
    def eof(_):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert cli._confirm("Type yes: ") is False
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli._ask("ok?") is False


def test_ctrl_c_prints_a_plain_message_not_a_traceback(monkeypatch, capsys):
    def boom(a, s):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "_cmd_stop", boom)
    monkeypatch.setattr(cli, "_API_COMMANDS", ())
    parser = cli.build_parser()
    parser.set_defaults()
    monkeypatch.setattr(cli, "build_parser", lambda: _Parser(boom))
    code = cli.main(["stop"])
    err = capsys.readouterr().err
    assert code == codes.FAILED and "Cancelled" in err and "Traceback" not in err


class _Parser:
    def __init__(self, func):
        self.func = func

    def parse_args(self, argv):
        import argparse
        return argparse.Namespace(func=self.func, json=False)


# --- item 32: secrets in errors in text mode -------------------------------------------------


def test_text_mode_errors_are_redacted(monkeypatch, capsys):
    def boom(a, s):
        raise ValueError(f"refusing to type 'boot system ftp://admin:{SECRET}@10.0.0.9/c.bin'")
    monkeypatch.setattr(cli, "build_parser", lambda: _Parser(boom))
    code = cli.main(["x"])
    err = capsys.readouterr().err
    assert code == codes.FAILED and SECRET not in err and "refusing to type" in err


# --- item 27: non-TTY wording -----------------------------------------------------------------


def test_not_a_terminal_hint_with_yes_points_at_the_plan(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    a = type("A", (), {"json": False, "yes": True})()
    cli._not_a_terminal(api.Result(codes.NEEDS_CONFIRM, {}), a, "undo")
    err = capsys.readouterr().err
    assert "--plan" in err and "add --yes" not in err


# --- regressions: stop with a top-level flag, read-only commands with PT closed ----------------


@pytest.mark.parametrize("cmd", [
    "python -m ciscopktrewind --json start --background",
    "/venv/bin/ciscopktrewind --json start",
    "python -m ciscopktrewind --json --json start",
    '"C:\\venv\\Scripts\\python.exe" -m ciscopktrewind.daemon start --interval 1 --log-file "C:\\w.log"',
    '"C:\\venv\\Scripts\\python.exe" "C:\\venv\\Scripts\\ciscopktrewind.exe" start',
])
def test_watcher_identity_accepts_top_level_options_before_start(store, monkeypatch, cmd):
    monkeypatch.setattr(api, "_process_command", lambda pid: cmd)
    assert api._watcher_identity(store, "0123456789abcdef", 4242) is True


def test_stale_heartbeat_alone_does_not_make_a_live_watcher_stale(store, monkeypatch):
    """ps can't tell (or Windows) and the heartbeat is old (laptop slept): don't delete the lock."""
    path = write_lock(store, "0123456789abcdef", os.getpid(), age=3600)
    monkeypatch.setattr(api, "_process_command", lambda pid: None)
    assert api._watcher_identity(store, "0123456789abcdef", os.getpid()) is None
    assert path.exists()


def test_a_dead_pid_with_no_ps_is_a_leftover(store, monkeypatch):
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    monkeypatch.setattr(api, "_process_command", lambda pid: None)
    assert api._watcher_identity(store, "0123456789abcdef", p.pid) is False


def test_a_reused_pid_of_another_program_is_not_a_watcher(store):
    """Real command-line lookup (ps on POSIX, NtQueryInformationProcess on Windows)."""
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        cmd = None
        for _ in range(50):                             # Windows: the child may not be readable at once
            cmd = api._process_command(p.pid)
            if cmd:
                break
            time.sleep(0.05)
        assert cmd and "time.sleep(60)" in cmd
        assert api._watcher_identity(store, "0123456789abcdef", p.pid) is False
    finally:
        p.kill()
        p.wait()


def test_windows_reads_the_command_line_without_ps(monkeypatch):
    monkeypatch.setattr(api.sys, "platform", "win32")
    monkeypatch.setattr(api, "_windows_command_line", lambda pid: f"python -m ciscopktrewind.daemon start {pid}")
    assert api._process_command(4242) == "python -m ciscopktrewind.daemon start 4242"
    assert api._process_command(0) is None and api._process_command(True) is None


def test_cli_read_only_commands_use_the_quick_probe_not_the_default_connect(store, tmp_path, monkeypatch):
    from ciscopktrewind.transports import pt_bridge
    lab = Lab3(tmp_path / "labs")
    from test_i_api import watch, shut
    watch(store, lab, None, shut)
    from ciscopktrewind import store as store_mod
    monkeypatch.setattr(store_mod, "HEARTBEAT_STALE", -1.0)
    seen = []

    def fake_connect(*a, **k):
        seen.append(k)
        raise TransportError("closed")
    monkeypatch.setattr(pt_bridge, "connect", fake_connect)
    for argv in (["history"], ["log"], ["forget", "--yes"]):
        seen.clear()
        cli.main(argv + ["--json"])
        assert seen and all(k.get("wait_for_pt") == 0 and k.get("host_if_missing") is False for k in seen), argv


def test_read_only_history_does_not_write_lab_json(store, tmp_path, monkeypatch):
    from ciscopktrewind import store as store_mod
    from test_i_api import watch, shut
    lab = Lab3(tmp_path / "labs")
    watch(store, lab, None, shut)
    monkeypatch.setattr(store_mod, "HEARTBEAT_STALE", -1.0)
    files = list((store.root / "labs").glob("*/lab.json"))
    assert files
    for f in files:
        f.write_text(json.dumps({"device_keys": json.loads(f.read_text())["device_keys"] + ["zz"], "names": []}))
    contents = [f.read_text() for f in files]
    api.history(store=store, lab_factory=lambda: (lab, lambda: None))
    assert [f.read_text() for f in files] == contents
