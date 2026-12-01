"""The hermetic guard (tests/_hermetic_guard.py, wired by tests/conftest.py) blocks every
forbidden action.

SAFETY: the proofs below never perform a forbidden action for real. Each one first replaces the
layers UNDERNEATH the guard (socket connect/bind, Popen.__init__, os.system, os.posix_spawn, ...)
with recording stubs, then installs a fresh guard on top. If the guard is broken, or conftest.py
is deleted, a forbidden call lands on a stub and the test fails; nothing real is touched.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

import _hermetic_guard as hg
from ciscopktrewind.transports import bridge_host


@pytest.fixture
def layer(monkeypatch):
    """(state, calls): a fresh guard installed over recording stubs."""
    calls: list = []

    def rec(name, ret=None):
        def stub(*a, **k):
            calls.append((name, a[1:] if name in ("connect", "connect_ex", "bind", "popen") else a))
            return ret
        return stub

    monkeypatch.setattr(socket.socket, "connect", rec("connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", rec("connect_ex", 0))
    monkeypatch.setattr(socket.socket, "bind", rec("bind"))

    def popen_stub(self, *a, **k):
        self._child_created = False
        calls.append(("popen", a))

    monkeypatch.setattr(subprocess.Popen, "__init__", popen_stub)
    for n in hg.OS_SPAWN_NAMES:
        if hasattr(os, n):
            monkeypatch.setattr(os, n, rec(n, 0))
    state = hg.State(violations=[])
    hg.install(state, monkeypatch)
    return state, calls


def _blocked(state, calls, fn):
    before = len(calls)
    with pytest.raises(BaseException) as ei:
        fn()
    assert type(ei.value).__name__ == "HermeticViolation"
    assert state.violations, "guard must record the violation for teardown"
    state.violations.clear()
    assert len(calls) == before, "forbidden call reached the layer underneath the guard"


# ---- the real, global guard is in place (safe: no forbidden action is performed) ----------

def test_global_guard_is_installed():
    assert getattr(socket.socket.connect, "_hermetic_guard", False)
    assert getattr(socket.socket.bind, "_hermetic_guard", False)
    assert getattr(subprocess.Popen.__init__, "_hermetic_guard", False)
    assert getattr(os.system, "_hermetic_guard", False)
    assert hg.SESSION_ROOT is not None


def test_env_points_into_the_sandbox(_hermetic):
    root = str(_hermetic)
    for var in ("CISCOPKTREWIND_HOME", "HOME", "XDG_STATE_HOME", "LOCALAPPDATA", "APPDATA"):
        assert os.environ[var].startswith(root), var
    assert str(Path.home()).startswith(root)


def test_token_path_resolves_under_the_sandbox(_hermetic):
    assert str(bridge_host.token_path()).startswith(str(_hermetic))


def test_token_path_falls_back_under_sandbox_home(_hermetic, monkeypatch):
    for v in ("XDG_STATE_HOME", "LOCALAPPDATA", "APPDATA"):
        monkeypatch.delenv(v)
    assert str(bridge_host.token_path()).startswith(str(_hermetic))


def test_session_bootstrap_redirects_env_before_any_test(tmp_path, monkeypatch):
    for v in ("HOME", "USERPROFILE", "XDG_STATE_HOME", "LOCALAPPDATA", "APPDATA", "CISCOPKTREWIND_HOME"):
        monkeypatch.setenv(v, "/real/place")
    for v in ("PYTHONPATH", "HERMETIC_CHILD_GUARD", "HERMETIC_BRIDGE_PORT", "HERMETIC_ALLOW_BRIDGE",
              "HERMETIC_ALLOW_START"):
        monkeypatch.setenv(v, "x")          # registers restore of the vars bootstrap overwrites
    root = hg.bootstrap_session_env(cleanup=False, base=tmp_path)
    try:
        for v in ("HOME", "USERPROFILE", "XDG_STATE_HOME", "LOCALAPPDATA", "APPDATA", "CISCOPKTREWIND_HOME"):
            assert os.environ[v].startswith(str(root)), v
        assert str(root).startswith(str(tmp_path))
        assert os.environ["PYTHONPATH"].split(os.pathsep)[0] == str(root / "childguard")
        assert (root / "childguard" / "sitecustomize.py").is_file()
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ---- classification (pure functions) ------------------------------------------------------

@pytest.mark.parametrize("addr", [
    ("127.0.0.1", 54321), ("localhost", 54321), ("::1", 54321, 0, 0), ("0.0.0.0", 54321), ("", 54321),
    ("::ffff:127.0.0.1", 54321), ("::FFFF:127.0.0.1", 54321, 0, 0), ("127.0.0.2", 54321),
    ("::", 54321), (b"127.0.0.1", 54321), ("127.0.0.1", "54321"), ("LOCALHOST", 54321),
])
def test_is_real_bridge_true(addr):
    assert hg.is_real_bridge(addr)


@pytest.mark.parametrize("addr", [
    ("127.0.0.1", 54322), ("127.0.0.1", 0), ("example.com", 54321), ("10.0.0.5", 54321), "/tmp/sock", None, (),
])
def test_is_real_bridge_false(addr):
    assert not hg.is_real_bridge(addr)


@pytest.mark.parametrize("cmd", [
    ["ciscopktrewind", "start"],
    ["/usr/local/bin/ciscopktrewind", "start", "--background"],
    ["C:\\x\\ciscopktrewind.exe", "start"],
    [sys.executable, "-m", "ciscopktrewind", "start", "--interval", "2"],
    [sys.executable, "-m", "ciscopktrewind.daemon", "start"],
    [sys.executable, "-m", "ciscopktrewind.cli", "start"],
    [sys.executable, "-c", "from ciscopktrewind import cli; cli.main(['start'])"],
    [sys.executable, "-c", "import ciscopktrewind.cli as c; c.main(['start', '--background'])"],
    ["sh", "-c", "ciscopktrewind start"],
    ["/bin/sh", "-c", "nohup ciscopktrewind start --background &"],
    ["cmd", "/c", "ciscopktrewind.exe start"],
    "ciscopktrewind start",
    "python -m ciscopktrewind.cli start",
])
def test_is_real_start_true(cmd):
    assert hg.is_real_start(cmd)


@pytest.mark.parametrize("cmd", [
    ["ciscopktrewind", "status"],
    [sys.executable, "-c", "print('start')"],
    [sys.executable, "/Users/x/Projects/ciscopktrewind/.venv/bin/tool", "start"],
    ["/Users/x/Projects/ciscopktrewind/.venv/bin/python", "-c", "print(1)"],
    ["git", "start"],
    ["sh", "-c", "echo start"],
    "ls -l",
])
def test_is_real_start_false(cmd):
    assert not hg.is_real_start(cmd)


# ---- the guard layer, proven over stubs ---------------------------------------------------

@pytest.mark.parametrize("host", [
    "127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1", "0.0.0.0", "127.0.0.2",
])
def test_guard_blocks_connect_to_real_bridge(host, layer):
    state, calls = layer
    s = socket.socket()
    try:
        _blocked(state, calls, lambda: s.connect((host, 54321)))
        _blocked(state, calls, lambda: s.connect_ex((host, 54321)))
    finally:
        s.close()


@pytest.mark.parametrize("host", ["127.0.0.1", "0.0.0.0", "localhost", "::1", "::ffff:127.0.0.1", ""])
def test_guard_blocks_binding_or_hosting_on_real_bridge_port(host, layer):
    state, calls = layer
    s = socket.socket()
    try:
        _blocked(state, calls, lambda: s.bind((host, 54321)))
    finally:
        s.close()


def test_guard_blocks_create_connection_and_http(layer):
    import http.client
    state, calls = layer
    _blocked(state, calls, lambda: socket.create_connection(("127.0.0.1", 54321), timeout=1))
    _blocked(state, calls,
             lambda: http.client.HTTPConnection("127.0.0.1", 54321, timeout=1).request("GET", "/ping"))


def test_guard_allows_other_ports(layer):
    state, calls = layer
    s = socket.socket()
    s.connect(("127.0.0.1", 54322))
    s.bind(("127.0.0.1", 0))
    s.close()
    assert [c[0] for c in calls] == ["connect", "bind"]
    assert not state.violations


START_CMDS = [
    ["ciscopktrewind", "start"],
    ["/usr/local/bin/ciscopktrewind", "start", "--background"],
    [sys.executable, "-m", "ciscopktrewind", "start", "--interval", "2"],
    [sys.executable, "-m", "ciscopktrewind.daemon", "start"],
    [sys.executable, "-m", "ciscopktrewind.cli", "start"],
    [sys.executable, "-c", "from ciscopktrewind import cli; cli.main(['start'])"],
    ["sh", "-c", "ciscopktrewind start"],
    "ciscopktrewind start",
]


@pytest.mark.parametrize("cmd", START_CMDS)
def test_guard_blocks_real_start_popen(cmd, layer):
    state, calls = layer
    _blocked(state, calls, lambda: subprocess.Popen(cmd))


def test_guard_blocks_real_start_via_run(layer):
    state, calls = layer
    _blocked(state, calls, lambda: subprocess.run([sys.executable, "-m", "ciscopktrewind", "start"]))


def test_guard_blocks_real_start_via_os_system(layer):
    state, calls = layer
    _blocked(state, calls, lambda: os.system("ciscopktrewind start"))
    _blocked(state, calls, lambda: os.system("python -m ciscopktrewind.cli start"))


@pytest.mark.skipif(not hasattr(os, "posix_spawn"), reason="posix only")
def test_guard_blocks_real_start_via_posix_spawn(layer):
    state, calls = layer
    argv = [sys.executable, "-m", "ciscopktrewind", "start"]
    _blocked(state, calls, lambda: os.posix_spawn(sys.executable, argv, dict(os.environ)))
    _blocked(state, calls, lambda: os.posix_spawnp("ciscopktrewind", ["ciscopktrewind", "start"], {}))


@pytest.mark.skipif(not hasattr(os, "execv"), reason="no os.exec*")
def test_guard_blocks_real_start_via_exec_and_spawn(layer):
    state, calls = layer
    _blocked(state, calls, lambda: os.execv("/bin/sh", ["sh", "-c", "ciscopktrewind start"]))
    _blocked(state, calls, lambda: os.spawnv(os.P_NOWAIT, "/bin/sh", ["sh", "-c", "ciscopktrewind start"]))
    _blocked(state, calls, lambda: os.spawnl(os.P_NOWAIT, sys.executable, "python", "-m", "ciscopktrewind", "start"))
    if hasattr(os, "spawnlp"):                  # the PATH-searching spawn*p variants are POSIX only
        _blocked(state, calls, lambda: os.spawnlp(os.P_NOWAIT, "ciscopktrewind", "ciscopktrewind", "start"))


def test_guard_allows_unrelated_subprocesses(layer):
    state, calls = layer
    subprocess.Popen([sys.executable, "-c", "print(1)"])
    subprocess.Popen(["ciscopktrewind", "status"])
    os.system("echo hi")
    assert [c[0] for c in calls] == ["popen", "popen", "system"]
    assert not state.violations


def test_allow_markers_lift_blocks_in_state(monkeypatch, layer):
    state, calls = layer
    state.allow_bridge = True
    state.allow_start = True
    s = socket.socket()
    s.connect(("127.0.0.1", 54321))      # lands on the stub only
    s.bind(("127.0.0.1", 54321))
    s.close()
    subprocess.Popen(["ciscopktrewind", "start"])
    assert [c[0] for c in calls] == ["connect", "bind", "popen"]
    assert not state.violations


def test_violations_are_not_swallowed_by_except_exception(layer):
    state, calls = layer
    s = socket.socket()
    try:
        try:
            s.connect(("127.0.0.1", 54321))
        except Exception:      # noqa: BLE001 - code under test swallowing errors
            pytest.fail("HermeticViolation must not be an Exception subclass")
    except BaseException as e:
        assert type(e).__name__ == "HermeticViolation"
    finally:
        s.close()
    assert state.violations
    state.violations.clear()


# ---- unrelated activity still works with the real global guard ----------------------------

def test_unrelated_connect_and_subprocess_still_work():
    r = subprocess.run([sys.executable, "-c", "print(1)"], capture_output=True, text=True)
    assert r.stdout.strip() == "1"
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    c = socket.create_connection(srv.getsockname(), timeout=2)
    c.close()
    srv.close()


@pytest.mark.allow_bridge_port
@pytest.mark.allow_real_start
def test_opt_in_markers_set_state(request):
    # we perform no forbidden action: just check the fixture mapped the markers
    assert hg.GLOBAL_STATE.allow_bridge and hg.GLOBAL_STATE.allow_start


def test_no_opt_in_by_default():
    assert not hg.GLOBAL_STATE.allow_bridge and not hg.GLOBAL_STATE.allow_start


# ---- child processes are guarded too ------------------------------------------------------

def _child_env(tmp_path, port, **extra):
    d = hg.make_child_guard_dir(tmp_path / "cg")
    empty = tmp_path / "emptybin"
    empty.mkdir(exist_ok=True)
    env = dict(os.environ)
    env.update({"PYTHONPATH": str(d), "PATH": str(empty), "HERMETIC_CHILD_GUARD": "1",
                "HERMETIC_BRIDGE_PORT": str(port), "HERMETIC_ALLOW_BRIDGE": "0", "HERMETIC_ALLOW_START": "0"})
    env.update(extra)
    return env


def test_child_process_connect_to_bridge_port_is_blocked(tmp_path):
    # The "bridge" is OUR OWN listener on a random port that the child guard is told to protect.
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    code = (
        "import socket\n"
        "s = socket.socket()\n"
        f"try:\n    s.connect(('127.0.0.1', {port}))\n    print('CONNECTED')\n"
        "except BaseException as e:\n    print(type(e).__name__)\n"
        f"try:\n    s.bind(('127.0.0.1', {port}))\n    print('BOUND')\n"
        "except BaseException as e:\n    print(type(e).__name__)\n"
    )
    try:
        r = subprocess.run([sys.executable, "-c", code], env=_child_env(tmp_path, port),
                           capture_output=True, text=True, timeout=30)
    finally:
        srv.close()
    assert r.stdout.split() == ["HermeticViolation", "HermeticViolation"], r.stdout + r.stderr


def test_child_process_start_is_blocked_and_marker_env_lifts_it(tmp_path):
    # PATH is an empty dir, so even a broken guard cannot launch a real ciscopktrewind.
    code = (
        "import subprocess\n"
        "try:\n    subprocess.Popen(['ciscopkt' + 'rewind', 'st' + 'art'])\n    print('LAUNCHED')\n"
        "except BaseException as e:\n    print(type(e).__name__)\n"
    )
    r = subprocess.run([sys.executable, "-c", code], env=_child_env(tmp_path, 54321),
                       capture_output=True, text=True, timeout=30)
    assert r.stdout.split() == ["HermeticViolation"], r.stdout + r.stderr
    r = subprocess.run([sys.executable, "-c", code],
                       env=_child_env(tmp_path, 54321, HERMETIC_ALLOW_START="1"),
                       capture_output=True, text=True, timeout=30)
    assert r.stdout.split() == ["FileNotFoundError"], r.stdout + r.stderr


def test_children_of_a_test_inherit_the_child_guard():
    assert os.environ.get("HERMETIC_CHILD_GUARD") == "1"
    assert (Path(os.environ["PYTHONPATH"].split(os.pathsep)[0]) / "sitecustomize.py").is_file()
