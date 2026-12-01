"""Hermetic guard implementation (standard library only). Wired up by tests/conftest.py.

No test may touch the real user store, the real Packet Tracer bridge (127.0.0.1:54321) or start a
real ciscopktrewind process. The guard

  * redirects HOME / XDG_STATE_HOME / LOCALAPPDATA / CISCOPKTREWIND_HOME ... into a temp dir the
    moment conftest is imported (so collection-time and session-fixture code is covered too),
  * patches socket connect/connect_ex/bind, subprocess.Popen and the os.system/exec/spawn family
    for the whole session (not per test); per-test state only carries the opt-in flags and the
    violations list,
  * guards child Python processes through a sitecustomize.py on PYTHONPATH.

HermeticViolation derives from BaseException so code under test cannot swallow it.
"""

from __future__ import annotations

import atexit
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

DEFAULT_BRIDGE_PORT = 54321
OS_SPAWN_NAMES = (
    "system", "posix_spawn", "posix_spawnp",
    "execv", "execve", "execvp", "execvpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
)
ENV_VARS = ("HOME", "USERPROFILE", "XDG_STATE_HOME", "LOCALAPPDATA", "APPDATA", "CISCOPKTREWIND_HOME")


class HermeticViolation(BaseException):
    """A test reached outside its sandbox."""


class State:
    def __init__(self, violations=None, allow_bridge=False, allow_start=False, port=DEFAULT_BRIDGE_PORT):
        self.violations = violations      # list, or None outside a test
        self.allow_bridge = allow_bridge
        self.allow_start = allow_start
        self.port = port


GLOBAL_STATE = State()
SESSION_ROOT: Path | None = None


# ---- classification -----------------------------------------------------------------------

def _host_is_local(host) -> bool:
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("latin-1")
    host = str(host).strip().lower().strip("[]")
    host = host.split("%", 1)[0]
    if host in ("", "localhost", "ip6-localhost", "ip6-loopback") or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return ip.is_loopback or ip.is_unspecified


def is_real_bridge(address, port: int = DEFAULT_BRIDGE_PORT) -> bool:
    try:
        host, p = address[0], address[1]
        return int(p) == int(port) and _host_is_local(host)
    except (TypeError, IndexError, ValueError, KeyError):
        return False


def _flatten(obj, out):
    if isinstance(obj, (str, bytes, os.PathLike)):
        try:
            out.append(os.fsdecode(obj))
        except TypeError:
            pass
    elif isinstance(obj, (list, tuple)):
        for x in obj:
            _flatten(x, out)
    return out


_MENTION = re.compile(r"(?<![\w/\\.-])ciscopktrewind(?:\.exe)?(?:\.\w+)*(?![\w/\\-])", re.IGNORECASE)
_START = re.compile(r"(?<![\w-])start(?![\w-])", re.IGNORECASE)
_CODEISH = re.compile(r"[\s'\"();]")
_NAMES = {"ciscopktrewind", "ciscopktrewind.exe"}


def is_real_start(*args) -> bool:
    """True if the command (argv list, command string, or nested) launches `ciscopktrewind start`."""
    parts: list[str] = []
    for a in args:
        _flatten(a, parts)
    tokens = list(parts)
    for p in parts:                      # a command string / sh -c body is also seen word by word
        if _CODEISH.search(p):
            tokens.extend(re.split(r"[\s;&|()'\"]+", p))
    mentions = any(_MENTION.search(p) for p in parts if _CODEISH.search(p) or p.startswith("-"))
    mentions = mentions or any(
        _MENTION.fullmatch(t) or Path(t.replace("\\", "/")).name.lower() in _NAMES for t in tokens
    )
    mentions = mentions or any(_MENTION.search(t) for t in tokens)
    if not mentions:
        return False
    return any(t.lower() == "start" for t in tokens) or any(
        _START.search(p) for p in parts if _CODEISH.search(p)
    )


# ---- installation -------------------------------------------------------------------------

def _violate(state: State, msg: str):
    if state.violations is not None:
        state.violations.append(msg)
    raise HermeticViolation(msg)


def _mark(fn):
    fn._hermetic_guard = True
    return fn


def install(state: State, monkeypatch=None) -> None:
    """Install a guard layer over whatever is currently there (permanent, or undone with monkeypatch)."""

    def put(obj, name, value):
        if monkeypatch is not None:
            monkeypatch.setattr(obj, name, value)
        else:
            setattr(obj, name, value)

    real_connect, real_connect_ex, real_bind = socket.socket.connect, socket.socket.connect_ex, socket.socket.bind
    real_init = subprocess.Popen.__init__

    def check_net(address, what):
        if not state.allow_bridge and is_real_bridge(address, state.port):
            _violate(state, f"test tried to {what} the real Packet Tracer bridge {address!r}")

    def check_cmd(what, *a):
        if not state.allow_start and is_real_start(*a):
            _violate(state, f"test tried to launch a real `ciscopktrewind start` via {what}: {a!r}")

    @_mark
    def guard_connect(self, address, *a, **k):
        check_net(address, "connect to")
        return real_connect(self, address, *a, **k)

    @_mark
    def guard_connect_ex(self, address, *a, **k):
        check_net(address, "connect to")
        return real_connect_ex(self, address, *a, **k)

    @_mark
    def guard_bind(self, address, *a, **k):
        check_net(address, "bind/host on")
        return real_bind(self, address, *a, **k)

    @_mark
    def guard_init(self, args, *a, **k):
        check_cmd("subprocess.Popen", args)
        return real_init(self, args, *a, **k)

    put(socket.socket, "connect", guard_connect)
    put(socket.socket, "connect_ex", guard_connect_ex)
    put(socket.socket, "bind", guard_bind)
    put(subprocess.Popen, "__init__", guard_init)

    for name in OS_SPAWN_NAMES:
        real = getattr(os, name, None)
        if real is None:
            continue

        def make(real=real, name=name):
            @_mark
            def guarded(*a, **k):
                check_cmd(f"os.{name}", [x for x in a if not isinstance(x, (int, dict))],
                          [v for v in k.values() if not isinstance(v, (int, dict))])
                return real(*a, **k)
            return guarded

        put(os, name, make())


# ---- session bootstrap / child guard ------------------------------------------------------

_CHILD_SITECUSTOMIZE = '''\
import os, sys
if os.environ.get("HERMETIC_CHILD_GUARD") == "1":
    _d = {tests_dir!r}
    sys.path.insert(0, _d)
    try:
        import _hermetic_guard as _g
        _g.install_from_env()
    finally:
        try:
            sys.path.remove(_d)
        except ValueError:
            pass
'''


def make_child_guard_dir(path: Path) -> Path:
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    (path / "sitecustomize.py").write_text(
        _CHILD_SITECUSTOMIZE.format(tests_dir=str(Path(__file__).resolve().parent)), encoding="utf-8")
    return path


def install_from_env() -> None:
    """Child-process entry point (called by sitecustomize)."""
    try:
        port = int(os.environ.get("HERMETIC_BRIDGE_PORT", DEFAULT_BRIDGE_PORT))
    except ValueError:
        port = DEFAULT_BRIDGE_PORT
    install(State(
        violations=None,
        allow_bridge=os.environ.get("HERMETIC_ALLOW_BRIDGE") == "1",
        allow_start=os.environ.get("HERMETIC_ALLOW_START") == "1",
        port=port,
    ))


def bootstrap_session_env(cleanup: bool = True, base: Path | None = None) -> Path:
    """Point every home/state env var into a fresh temp dir and arm the child guard."""
    global SESSION_ROOT
    root = Path(tempfile.mkdtemp(prefix="cpr-hermetic-", dir=str(base) if base else None)).resolve()
    sub = {"HOME": "home", "USERPROFILE": "home", "XDG_STATE_HOME": "state", "LOCALAPPDATA": "local",
           "APPDATA": "appdata", "CISCOPKTREWIND_HOME": "cpr"}
    for d in set(sub.values()):
        (root / d).mkdir()
    for var, d in sub.items():
        os.environ[var] = str(root / d)
    guard_dir = make_child_guard_dir(root / "childguard")
    existing = os.environ.get("PYTHONPATH", "")
    os.environ["PYTHONPATH"] = str(guard_dir) + (os.pathsep + existing if existing else "")
    os.environ["HERMETIC_CHILD_GUARD"] = "1"
    os.environ["HERMETIC_BRIDGE_PORT"] = str(DEFAULT_BRIDGE_PORT)
    os.environ["HERMETIC_ALLOW_BRIDGE"] = "0"
    os.environ["HERMETIC_ALLOW_START"] = "0"
    if cleanup:
        SESSION_ROOT = root
        atexit.register(shutil.rmtree, str(root), ignore_errors=True)
    return root
