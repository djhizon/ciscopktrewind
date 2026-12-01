"""Transport fixes: a damaged bridge token file is replaced, never deleted, so two processes
starting together end up with one token."""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from ciscopktrewind.transports import bridge_host

SRC = str(Path(bridge_host.__file__).resolve().parents[2])


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.delenv(bridge_host.TOKEN_ENV, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    bridge_host.reset_token_cache()
    path = bridge_host.token_path()
    path.parent.mkdir(parents=True)
    yield path
    bridge_host.reset_token_cache()


def _damaged(path):
    path.write_text("junk", encoding="utf-8")
    old = time.time() - 60
    os.utime(path, (old, old))


def test_damaged_token_file_is_never_deleted_while_repairing(state, monkeypatch):
    _damaged(state)
    unlinked = []
    real = Path.unlink

    def spy(self, *a, **k):
        unlinked.append(self)
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "unlink", spy)
    tok = bridge_host.get_bridge_token()
    assert state not in unlinked                       # a file another process just made would be lost
    assert state.read_text(encoding="utf-8") == tok and len(tok) >= 32
    assert not list(state.parent.glob("*.lock")) and not list(state.parent.glob("*.tmp"))


def test_processes_repairing_together_agree_on_one_token(state, tmp_path):
    _damaged(state)
    code = ("import sys; sys.path.insert(0, sys.argv[1]); "
            "from ciscopktrewind.transports import bridge_host as b; print(b.get_bridge_token())")
    env = dict(os.environ)
    procs = [subprocess.Popen([sys.executable, "-c", code, SRC], stdout=subprocess.PIPE, text=True, env=env)
             for _ in range(8)]
    outs = [p.communicate(timeout=60)[0].strip() for p in procs]
    assert len(set(outs)) == 1
    assert state.read_text(encoding="utf-8") == outs[0]
