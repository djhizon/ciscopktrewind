"""Global hermetic guard: no test may touch the real user store, the real Packet Tracer
bridge (127.0.0.1:54321) or start a real ciscopktrewind process. Implementation lives in
tests/_hermetic_guard.py; this file wires it into pytest.

The guard is armed at import time (before collection and before any session fixture):
the home/state env vars point into a temp dir and socket/subprocess/os layers are patched.

Opt-ins (only for tests that host their OWN bridge on a random port or stub the launcher):
  @pytest.mark.allow_bridge_port   - connects/binds on port 54321 are not blocked
  @pytest.mark.allow_real_start    - launching `ciscopktrewind start` is not blocked
"""

from __future__ import annotations

import pytest

import _hermetic_guard as hg
from _hermetic_guard import HermeticViolation  # noqa: F401  (re-exported for tests)

hg.bootstrap_session_env()
hg.install(hg.GLOBAL_STATE)


def pytest_configure(config):
    config.addinivalue_line("markers", "allow_bridge_port: test may connect to port 54321 (own bridge)")
    config.addinivalue_line("markers", "allow_real_start: test may launch `ciscopktrewind start`")


@pytest.fixture(autouse=True)
def _hermetic(request, tmp_path_factory, monkeypatch):
    root = tmp_path_factory.mktemp("hermetic")
    for name in ("home", "state", "local", "appdata", "cpr"):
        (root / name).mkdir()
    monkeypatch.setenv("HOME", str(root / "home"))
    monkeypatch.setenv("USERPROFILE", str(root / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(root / "state"))
    monkeypatch.setenv("LOCALAPPDATA", str(root / "local"))
    monkeypatch.setenv("APPDATA", str(root / "appdata"))
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(root / "cpr"))
    from ciscopktrewind.transports import bridge_host
    monkeypatch.delenv(bridge_host.TOKEN_ENV, raising=False)
    bridge_host.reset_token_cache()

    state = hg.GLOBAL_STATE
    state.violations = []
    state.allow_bridge = request.node.get_closest_marker("allow_bridge_port") is not None
    state.allow_start = request.node.get_closest_marker("allow_real_start") is not None
    monkeypatch.setenv("HERMETIC_ALLOW_BRIDGE", "1" if state.allow_bridge else "0")
    monkeypatch.setenv("HERMETIC_ALLOW_START", "1" if state.allow_start else "0")
    violations = state.violations
    yield root
    state.violations = None
    state.allow_bridge = state.allow_start = False
    bridge_host.reset_token_cache()
    if violations:
        raise HermeticViolation("; ".join(violations))
