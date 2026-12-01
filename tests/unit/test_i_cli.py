"""Package I (0.3): the command line over api.py: --json on every command (stable keys, exit
codes, never a secret), new commands, background watching, paste encodings, python -m."""

from __future__ import annotations

import codecs
import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

from ciscopktrewind import api, cli, codes, daemon
from ciscopktrewind.store import SnapshotStore, _host

from test_i_api import R1, SECRET, SHUT, Lab3, rewrite_timeline

ROOT = Path(__file__).resolve().parents[2]
BASE = {"v", "ok", "code", "name", "lines"}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "state"))
    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    lab = Lab3(tmp_path / "labs")
    monkeypatch.setattr(cli, "_connect_lab", lambda: (lab, lambda: None))
    # Fail closed: no test may start a real background watcher (it would reach a real PT).
    monkeypatch.setattr(daemon, "subprocess", types.SimpleNamespace(
        DEVNULL=subprocess.DEVNULL, run=refuse, Popen=refuse))
    monkeypatch.setattr(daemon.os, "kill", refuse)
    return lab


def refuse(*a, **k):
    raise AssertionError("a test tried to start or signal a real process")


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    assert SECRET not in out.out and SECRET not in out.err
    return code, out


def obj(capsys, *argv, keys=()):
    code, out = run(capsys, *argv, "--json")
    body = json.loads(out.out.strip().splitlines()[-1])
    assert BASE <= set(body), body
    assert body["v"] == 1 and body["code"] == code and body["name"] == codes.NAMES[code]
    assert body["ok"] == (code == codes.OK)
    assert set(keys) <= set(body), (set(keys) - set(body), body)
    return code, body


def started(capsys, lab, *scripts):
    lab.before_read = list(scripts)
    assert cli.main(["start", "--max-polls", str(max(len(scripts), 1))]) == 0
    capsys.readouterr()


# --- --json goldens -----------------------------------------------------------------------------


def test_json_start_streams_lines_then_one_result(lab, capsys):
    lab.before_read = [None, lambda l: l.ios.update(R1=SHUT)]
    code, out = run(capsys, "start", "--max-polls", "2", "--json")
    rows = [json.loads(x) for x in out.out.strip().splitlines()]
    assert code == 0 and all(r["v"] == 1 for r in rows)
    assert any("shutdown" in r.get("line", "") for r in rows[:-1])
    assert {"lab_id", "polls", "already", "switched_to"} <= set(rows[-1]) and rows[-1]["ok"]


def test_json_history_log_status(lab, capsys, monkeypatch):
    started(capsys, lab, None, lambda l: l.ios.update(R1=SHUT))
    code, body = obj(capsys, "history", keys=("lab_id", "entries", "damaged", "watching", "not_watching_since",
                                               "open_intents"))
    assert code == codes.OK and body["entries"]
    assert {"n", "at", "when", "kind", "device", "text", "hint"} <= set(body["entries"][0])
    code, body = obj(capsys, "log", keys=("lab_id", "rows", "damaged"))
    assert code in (codes.OK, codes.NOTHING)
    monkeypatch.setattr(cli, "_lab_device_names", lambda: ["R1", "PC1"])
    code, body = obj(capsys, "status", keys=("version", "python", "versions", "connected", "devices",
                                              "connect_error", "store", "private", "lab_id", "watching",
                                              "watcher_pid", "watching_since", "not_watching_since",
                                              "open_intents"))
    assert code == codes.OK and body["connected"] and body["devices"] == ["R1", "PC1"]


def test_json_undo_preview_plan_and_apply(lab, capsys):
    started(capsys, lab, None, lambda l: l.ios.update(R1=SHUT))
    keys = ("action", "lab_id", "change", "device", "scope", "also", "steps", "plan_id", "when")
    code, body = obj(capsys, "undo", keys=keys)
    assert code == codes.NEEDS_CONFIRM and body["plan_id"] and lab.ran == []
    code, body = obj(capsys, "undo", str(body["change"]), "--plan", body["plan_id"],
                     keys=keys + ("outcome", "result", "op_id", "save_point"))
    assert code == codes.OK and body["result"] == "checked" and lab.ios["R1"] == R1
    code, body = obj(capsys, "redo", "--yes", keys=("action", "undo", "changes", "result", "op_id"))
    assert code == codes.OK and lab.ios["R1"] == SHUT
    code, body = obj(capsys, "undo", "R11")
    assert code == codes.NOTHING and "Did you mean R1?" in body["lines"][-1]


def test_json_undo_is_an_agent_undo(lab, capsys, store):
    started(capsys, lab, None, lambda l: l.ios.update(R1=SHUT))
    rewrite_timeline(store, lambda e: {**e, "via": "cli"} if e.get("kind") == "change" else e)
    code, body = obj(capsys, "undo", "--yes")
    assert code == codes.REFUSED and lab.ran == [] and body["reason"] == "typed_change_needs_number"
    code, _ = run(capsys, "undo", "--yes")                     # a person at the terminal: allowed
    assert code == codes.OK


def test_json_save_and_rewind(lab, capsys):
    started(capsys, lab, None)
    code, body = obj(capsys, "save", "--name", "good", keys=("lab_id", "name", "label", "at", "when", "handle"))
    assert code == codes.OK and body["handle"] == "good"
    code, body = obj(capsys, "rewind", keys=("action", "lab_id", "save_points"))
    assert code == codes.OK and {"n", "name", "at", "when", "reason", "label", "handle"} <= set(body["save_points"][0])
    lab.ios["R1"] = SHUT
    code, body = obj(capsys, "rewind", "good", keys=("to", "handle", "later", "plan_id"))
    assert code == codes.NEEDS_CONFIRM
    code, body = obj(capsys, "rewind", "good", "--plan", body["plan_id"],
                     keys=("to", "op_id", "kept", "opened", "copy", "result", "checks", "mismatched"))
    assert code == codes.OK and lab.ios["R1"] == R1
    code, body = obj(capsys, "save", "--name", "x" * 70)
    assert code == codes.USAGE


def test_json_stop_forget_and_errors(lab, capsys, monkeypatch):
    code, body = obj(capsys, "stop", keys=("lab_id", "pid", "stopped"))
    assert code == codes.NOTHING
    started(capsys, lab, None)
    code, body = obj(capsys, "forget", keys=("lab_id", "changes", "save_points", "deleted", "devices"))
    assert code == codes.NEEDS_CONFIRM
    code, body = obj(capsys, "forget", "--yes")
    assert code == codes.OK and body["deleted"]

    def down():
        from ciscopktrewind.transports import TransportError
        raise TransportError("Packet Tracer isn't connected")
    monkeypatch.setattr(cli, "_connect_lab", down)
    code, body = obj(capsys, "undo", keys=("error",))
    assert code == codes.UNREACHABLE and body["error"] == "Packet Tracer isn't connected"
    code, out = run(capsys, "undo")
    assert code == codes.UNREACHABLE and out.err == "ciscopktrewind: error: Packet Tracer isn't connected\n"


def test_json_on_paste_mode_commands_and_no_secrets(tmp_path, lab, capsys):
    f = tmp_path / "r1.txt"
    f.write_text(R1)
    code, body = obj(capsys, "snapshot", str(f), "--device", "R1")
    assert code == 0 and body["lines"][0].startswith("saved ")
    sid = body["lines"][0].split()[1]
    code, body = obj(capsys, "show", sid, "--device", "R1")
    assert code == 0 and any("<redacted>" in ln for ln in body["lines"])
    code, out = run(capsys, "show", sid, "--device", "R1", "--show-secrets", "--json")
    assert code == codes.USAGE and out.out == "" and "never includes secrets" in out.err
    code, body = obj(capsys, "history", "--device", "R1")
    assert code == 0
    code, body = obj(capsys, "show", "nothex", "--device", "R1", keys=("error",))
    assert code == codes.FAILED


# --- text output and messages ---------------------------------------------------------------------


def test_text_undo_off_a_terminal_prints_plan_hint_and_stderr(lab, capsys):
    started(capsys, lab, None, lambda l: l.ios.update(R1=SHUT))
    code, out = run(capsys, "undo")
    assert code == codes.NEEDS_CONFIRM
    assert out.err == "Not a terminal: add --yes to undo without asking.\n"
    assert out.out.splitlines()[-1].startswith("To go ahead with exactly this plan: ciscopktrewind undo ")


def test_interactive_undo_asks_once(lab, capsys, monkeypatch):
    started(capsys, lab, None, lambda l: l.ios.update(R1=SHUT))
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "yes")
    code, out = run(capsys, "undo")
    assert code == codes.OK and asked == ["Type 'yes' to continue: "]
    lines = out.out.splitlines()
    assert lines[0].startswith("Undo one change: only R1 is touched.")
    assert lines.count(lines[0]) == 1 and lines[-1].endswith("(checked).")


def test_ctrl_c_stops_start_cleanly(lab, capsys):
    def interrupt(l):
        raise KeyboardInterrupt
    lab.before_read = [None, None, interrupt]
    code, out = run(capsys, "start", "--max-polls", "5")
    assert code == 0 and "Stopped. Your history is kept: ciscopktrewind history" in out.out


def test_start_log_file(lab, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    log = tmp_path / "watch.log"
    assert cli.main(["start", "--max-polls", "1", "--log-file", str(log)]) == 0
    sys.stdout.flush()
    assert "Watching 3 devices" in log.read_text(encoding="utf-8")


def test_utf16_and_bom_paste_files(tmp_path, lab, capsys):
    for i, (bom, enc) in enumerate(((codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF8, "utf-8"),
                                    (b"", "utf-16-le"))):
        f = tmp_path / f"r1-{i}.txt"
        f.write_bytes(bom + R1.encode(enc))
        code, out = run(capsys, "snapshot", str(f), "--device", "R1")
        assert code == 0, out.err
    assert out.out.endswith("(same state as before)\n")
    f = tmp_path / "bad.txt"
    f.write_bytes(b"hostname R1\n\x80\x81 not text\n")
    code, out = run(capsys, "snapshot", str(f), "--device", "R1")
    assert code == codes.FAILED and "save it as UTF-8" in out.err


def test_mcp_command_runs_the_server(lab, capsys, monkeypatch):
    from ciscopktrewind import mcp_server
    monkeypatch.setattr(mcp_server, "main", lambda: 0)
    assert cli.main(["mcp"]) == 0
    assert cli.main(["mcp", "--json"]) == codes.USAGE


def test_python_dash_m_works():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    r = subprocess.run([sys.executable, "-m", "ciscopktrewind", "--help"], capture_output=True, text=True,
                       env=env, timeout=60)
    assert r.returncode == 0 and "redo" in r.stdout and "forget" in r.stdout


def test_disk_full_is_plain(lab, capsys, monkeypatch, tmp_path):
    import errno

    def full(*a, **k):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(cli, "_read", full)
    code, out = run(capsys, "snapshot", str(tmp_path / "x.txt"), "--device", "R1")
    assert code == 1 and out.err == ("ciscopktrewind: error: the disk is full: free some space, "
                                     "then run the command again\n")


# --- background watching --------------------------------------------------------------------------


class FakeProc:
    def __init__(self, cmd, **kw):
        self.cmd, self.kw, self.pid, self.code = cmd, kw, 4242, None
        FakeProc.last = self

    def poll(self):
        return self.code


def fake_holder(monkeypatch, state):
    def holder(self, lab_id, kind):
        return {"pid": 4242, "started": "2026-12-01T10:02:00Z", "kind": kind, "host": _host()} \
            if kind == "watch" and state["alive"] else None
    monkeypatch.setattr(SnapshotStore, "lock_holder", holder)


def test_background_start_spawns_detached_and_stop_terminates(lab, capsys, monkeypatch):
    state = {"alive": False}

    def popen(cmd, **kw):
        state["alive"] = True                        # the child takes the watch lock
        return FakeProc(cmd, **kw)
    monkeypatch.setattr(daemon.subprocess, "Popen", popen)
    fake_holder(monkeypatch, state)
    state_alive_before = dict(state)
    code, out = run(capsys, "start", "--background", "--interval", "2")
    assert state_alive_before == {"alive": False}
    assert code == 0, out
    p = FakeProc.last
    # Windows runs the stop-file wrapper (daemon._main): it has no SIGTERM to send a console-less child.
    module = "ciscopktrewind.daemon" if sys.platform == "win32" else "ciscopktrewind"
    assert p.cmd[1:5] == ["-m", module, "start", "--interval"] and "--log-file" in p.cmd
    assert p.cmd[p.cmd.index("--log-file") + 1].endswith("watch.log")
    if sys.platform != "win32":
        assert p.kw["start_new_session"] is True
    assert p.kw["stdin"] == subprocess.DEVNULL and p.kw["env"]["CISCOPKTREWIND_HOME"]
    assert "Watching in the background (process 4242)" in out.out and "ciscopktrewind stop" in out.out
    # A second one: already watching.
    code, out = run(capsys, "start", "--background")
    assert code == 0 and out.out.startswith("Already watching this lab (since ")
    # stop: SIGTERM, then the lock goes.
    sent = []

    def kill(pid, sig):
        sent.append((pid, sig))
        state["alive"] = False
    monkeypatch.setattr(daemon.os, "kill", kill)
    monkeypatch.setattr(daemon, "_WINDOWS", False)
    monkeypatch.setattr(api, "_process_command", lambda pid: "python -m ciscopktrewind start")
    code, out = run(capsys, "stop")
    assert code == 0 and sent and sent[0][0] == 4242
    assert out.out.startswith("Stopped watching (process 4242).")
    code, out = run(capsys, "stop")
    assert code == codes.NOTHING and out.out == "Nothing is watching this lab.\n"


def test_background_child_that_dies_is_reported(lab, capsys, monkeypatch):
    def popen(cmd, **kw):
        kw["stdout"].write(b"ciscopktrewind: error: Packet Tracer isn't connected\n")
        p = FakeProc(cmd, **kw)
        p.code = 4
        return p
    monkeypatch.setattr(daemon.subprocess, "Popen", popen)
    fake_holder(monkeypatch, {"alive": False})
    code, out = run(capsys, "start", "--background")
    assert code == codes.FAILED and "stopped right away" in out.out and "isn't connected" in out.out


def test_windows_spawn_flags_and_taskkill(tmp_path, monkeypatch):
    monkeypatch.setattr(daemon, "_WINDOWS", True)
    seen = {}
    daemon.spawn(["x"], tmp_path / "w.log", popen=lambda cmd, **kw: seen.update(kw))
    assert seen["creationflags"] == daemon.DETACHED_PROCESS | daemon.CREATE_NEW_PROCESS_GROUP
    assert "start_new_session" not in seen
    calls = []
    gone = iter([False, True])
    ok = daemon.terminate(4242, lambda: next(gone, True), timeout=0.1, run=lambda a, **k: calls.append(a),
                          sleep=lambda s: None)
    assert ok and calls[0] == ["taskkill", "/PID", "4242"]


@pytest.mark.skipif(not hasattr(__import__("signal"), "SIGKILL"),
                    reason="POSIX SIGTERM/SIGKILL escalation; Windows (stop file, taskkill, taskkill /F) is "
                           "covered by test_windows_spawn_flags_and_taskkill and "
                           "test_windows_stop_uses_a_stop_file_before_force")
def test_terminate_forces_a_stuck_process(monkeypatch):
    monkeypatch.setattr(daemon, "_WINDOWS", False)
    sent = []
    import signal
    ok = daemon.terminate(4242, lambda: bool(sent and sent[-1][1] == signal.SIGKILL), timeout=0.01,
                          kill=lambda pid, sig: sent.append((pid, sig)), sleep=lambda s: None)
    assert ok and [s for _, s in sent] == [signal.SIGTERM, signal.SIGKILL]
    assert not daemon.terminate(os.getpid(), lambda: True)            # never ourselves


def test_undo_warns_when_not_watching(lab, capsys):
    started(capsys, lab, None, lambda l: l.ios.update(R1=SHUT))
    code, out = run(capsys, "undo", "--yes")
    assert code == 0 and any(ln.startswith("Not watching since ") for ln in out.out.splitlines())


def test_every_result_is_json_able_and_redacted():
    r = api._Run()
    r.say("enable secret 5 $1$abc$xyz")
    res = r.done(0, {"x": ["username a password 0 hunter2"]})
    assert "hunter2" not in json.dumps(res.data) and "$1$abc" not in res.lines[0]
