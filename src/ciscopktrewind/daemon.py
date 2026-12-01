"""Background watching: `start --background` and `stop` (0.3, package I).

The background watcher is an ordinary `python -m ciscopktrewind start` in its own session
(POSIX: start_new_session; Windows: DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, no
console window), writing its messages to <store>/labs/<lab>/watch.log. It takes the same
"watch" lock as a foreground `start`, so there is still one watcher per lab; `stop` finds
it through that lock and ends it (SIGTERM, which `start` turns into a clean stop; on
Windows taskkill), then waits until the lock is released.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

_WINDOWS = sys.platform == "win32"
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000


def stop_file(pid: int) -> Path:
    """Windows stop channel: a console-less process has no window to send WM_CLOSE to, so
    `stop` creates this file and the watcher (see `_main`) leaves its loop like Ctrl+C."""
    return Path(tempfile.gettempdir()) / f"ciscopktrewind-stop-{pid}"


def command(interval: float, log_file: Path, no_log: bool = False) -> list[str]:
    head = [sys.executable, "-m", "ciscopktrewind.daemon"] if _WINDOWS else [sys.executable, "-m", "ciscopktrewind"]
    cmd = head + ["start", "--interval", f"{interval:g}",
           "--log-file", str(log_file)]
    if no_log:
        cmd.append("--no-log")
    return cmd


def spawn(cmd: list[str], log_file: Path, env: dict | None = None, popen=None):
    """Start `cmd` detached from this terminal; its output goes to `log_file` (0600)."""
    popen = popen or subprocess.Popen                  # looked up now, so it can be replaced
    log_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "ab") as f:
        kw: dict = {"stdin": subprocess.DEVNULL, "stdout": f, "stderr": f, "close_fds": True,
                    "cwd": str(Path.home()), "env": env}
        if _WINDOWS:
            kw["creationflags"] = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        else:
            kw["start_new_session"] = True
        return popen(cmd, **kw)


def wait_until(check: Callable[[], bool], timeout: float, alive: Callable[[], bool] = lambda: True,
               sleep: Callable[[float], None] = time.sleep, step: float = 0.2) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        if check():
            return True
        if not alive() or time.monotonic() >= deadline:
            return check()
        sleep(step)


def terminate(pid: int, gone: Callable[[], bool], timeout: float = 10.0,
              kill: Callable[[int, int], None] | None = None, run=None,
              sleep: Callable[[float], None] = time.sleep) -> bool:
    """Ask the watcher `pid` to stop, wait until `gone()` (its lock is released); force it
    if it doesn't. True when it's gone."""
    kill = kill or os.kill
    run = run or subprocess.run
    if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return False
    if _WINDOWS:
        sf = stop_file(pid)
        try:
            sf.write_text("stop", encoding="ascii")        # the watcher polls this (clean stop)
        except OSError:
            pass
        run(["taskkill", "/PID", str(pid)], capture_output=True)   # old watchers with a window
        if wait_until(gone, timeout / 2, sleep=sleep):
            return True
        run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)   # last resort
        try:
            sf.unlink()
        except OSError:
            pass
        return wait_until(gone, timeout / 2, sleep=sleep)
    try:
        kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return wait_until(gone, 1.0, sleep=sleep)
    except PermissionError:
        return False
    if wait_until(gone, timeout, sleep=sleep):
        return True
    try:
        kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    return wait_until(gone, 2.0, sleep=sleep)


def tail(path: Path, lines: int = 5) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [ln for ln in text.splitlines() if ln.strip()][-lines:]


def _watch_stop_file(path: Path, interrupt: Callable[[], None], poll: float = 0.25) -> threading.Thread:
    def loop():
        while True:
            if path.exists():
                try:
                    path.unlink()
                except OSError:
                    pass
                interrupt()
                return
            time.sleep(poll)
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


def _main(argv: list[str]) -> int:
    """`python -m ciscopktrewind.daemon <args>`: the CLI, plus the stop-file watch (Windows)."""
    import _thread
    from .cli import main
    sf = stop_file(os.getpid())
    try:
        sf.unlink()
    except OSError:
        pass
    _watch_stop_file(sf, _thread.interrupt_main)
    return main(argv)


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
