"""Our own host for the Packet Tracer bridge (standard library only).

Packet Tracer's "MCP Control Center" extension (Mats2208's, v0.12.0, which `setup`
installs pinned by sha256) polls a small HTTP server on 127.0.0.1:54321. This module
speaks that protocol exactly, so the extension connects to us unchanged and his MCP
server (packet-tracer-mcp) can share a bridge we host, and we can share his:

  GET  /ping                 no token. {"service": "pt-mcp-bridge", "proto": 1, "id": <fp>}
                             where fp = sha256(token)[:16]: who holds the port, without the secret.
  GET  /status?t=<token>     {"connected", "last_poll_ago", "unauth_recent" (wrong token),
                             "notoken_recent" (no token at all; ours only), ...}
  GET  /next?t=<token>       the extension's long poll (up to 2 s): every queued request,
                             joined by "\\n"; it runs them as ONE script (runCode).
  POST /queue?t=<token>      body = JS to run. 200 "queued"; 503 when the queue is full.
  POST /result?t=&rid=<rid>  body = what the request's reportResult() sent back.
  GET  /result?t=&rid=&wait= the reply for rid, waiting up to `wait` s (max 60); 204 if none.

The token is a shared secret in a file the extension reads through PT's Script Engine
(same path and format as packet-tracer-mcp: `token_path()`). Binding to loopback isn't
the protection: any web page can send a text/plain POST to 127.0.0.1. The token is,
and the Host / Origin checks stop DNS rebinding. The token is never printed or logged.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socket
import threading
import time
import urllib.parse
from http.server import ThreadingHTTPServer
from pathlib import Path
from queue import Empty, Full, Queue

DEFAULT_PORT = 54321
MAX_BODY_BYTES = 1 << 20
MAX_QUEUE_ITEMS = 1000
MAX_RESULT_WAIT_SECONDS = 60.0
RESULT_TTL_SECONDS = 60.0
MAX_RESULT_ITEMS = 256
NEXT_LONGPOLL_SECONDS = 2.0
MAX_BATCH_COMMANDS = 200
CONNECTED_WITHIN_S = 10.0           # a poll this recent counts as "connected"
UNAUTH_RECENT_S = 30.0
HANDLER_TIMEOUT_S = 10.0
# Pending connections the OS holds while the accept loop is busy. socketserver's default is 5:
# a burst of callers (queue POSTs, /result waits, the extension's /next and its reply POSTs)
# overflows that, and Windows then answers RST (refused) and Linux drops the handshake (a
# multi-second stall), so a reply POST from PT could be refused and lost.
LISTEN_BACKLOG = 128

SERVICE = "pt-mcp-bridge"           # /ping identity; packet-tracer-mcp checks this name
PROTO = 1

# ---------------------------------------------------------------------------- token

TOKEN_ENV = "PT_MCP_BRIDGE_TOKEN"
_TOKEN_FILE = "bridge_token"
_MIN_LEN = 32
_VALID = re.compile(r"^[A-Za-z0-9_-]+$")
_token_cache: str | None = None
TOKEN_RACE_S = 2.0                  # an invalid token file younger than this may still be being written
_token_lock = threading.Lock()


class BridgeTokenError(RuntimeError):
    """The token override in the environment isn't usable."""


def token_dir() -> Path:
    """Where packet-tracer-mcp keeps the token, and where the extension looks for it
    (main.js `mcpTokenCandidates`: ~/AppData/Local/..., ~/.local/state/..., ~/.packet-tracer-mcp)."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        return Path(base) / "packet-tracer-mcp" if base else Path.home() / ".packet-tracer-mcp"
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return Path(xdg) / "packet-tracer-mcp"
    return Path.home() / ".local" / "state" / "packet-tracer-mcp"


def token_path() -> Path:
    return token_dir() / _TOKEN_FILE


def token_fingerprint(token: str) -> str:
    """Identifies a bridge without revealing its token (same as packet-tracer-mcp)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def _is_valid(token: str) -> bool:
    return len(token) >= _MIN_LEN and bool(_VALID.match(token))


def _read_token(path: Path) -> str | None:
    try:
        raw = path.read_text(encoding="utf-8-sig").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return raw if _is_valid(raw) else None


def _create_token(path: Path) -> str | None:
    """O_EXCL so two processes starting together agree on one token (the loser reads it)."""
    candidate = secrets.token_urlsafe(32)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return None
    with os.fdopen(fd, "w", encoding="utf-8") as fh:   # no trailing newline, like his
        fh.write(candidate)
        fh.flush()
        os.fsync(fh.fileno())
    return candidate


_REPAIR_LOCK_STALE_S = 10.0


def _repair_token(path: Path) -> str | None:
    """Replace a damaged token file without ever deleting it, so a process that creates
    the token at the same time can't have its file removed (and end up with another token).
    Repairs are serialised by a lock file; under it the file is read again (someone may have
    fixed it), else a new token is written to a temp file and moved over the damaged one.
    Returns the token, None if another process holds the lock, "" if the folder is unusable."""
    lock = path.with_name(path.name + ".lock")
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        try:
            if time.time() - lock.stat().st_mtime > _REPAIR_LOCK_STALE_S:
                lock.unlink()                      # left by a process that died
        except OSError:
            pass
        return None
    except PermissionError:
        # Windows: a lock another process just removed can still be "delete pending"
        # (someone had it open); that is busy, not an unusable folder. The caller retries.
        return None if os.name == "nt" else ""
    except OSError:
        return ""
    os.close(fd)
    tmp = path.with_name(path.name + f".{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        now = _read_token(path)
        if now:
            return now
        candidate = secrets.token_urlsafe(32)
        tfd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(tfd, "w", encoding="utf-8") as fh:
            fh.write(candidate)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        return candidate
    except OSError:
        return ""
    finally:
        for p in (tmp, lock):
            try:
                p.unlink()
            except OSError:
                pass


def get_bridge_token(refresh: bool = False) -> str:
    """The shared token: the env override, else the file (created the first time).

    Same rules as packet-tracer-mcp's bridge_token.get_bridge_token, so both programs
    and the extension agree. A damaged file is replaced; an unwritable folder gives a
    token for this process only (the extension then can't connect, and diagnose says so).
    """
    global _token_cache
    env = os.environ.get(TOKEN_ENV, "").strip()
    if env:
        if not _is_valid(env):
            raise BridgeTokenError(f"{TOKEN_ENV} is set but isn't a usable token (it needs at least "
                                   f"{_MIN_LEN} characters from A-Z a-z 0-9 _ -); unset it")
        return env
    with _token_lock:
        if _token_cache is not None and not refresh:
            return _token_cache
        path = token_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError:
            _token_cache = secrets.token_urlsafe(32)
            return _token_cache
        for _ in range(60):
            existing = _read_token(path)
            if existing:
                _token_cache = existing
                _tighten(path)
                return existing
            if path.exists():
                # Invalid. If it is brand new, another process may be between creating it
                # (O_EXCL) and writing it: wait and read again rather than delete theirs.
                try:
                    age = time.time() - path.stat().st_mtime
                except OSError:
                    age = TOKEN_RACE_S
                if 0 <= age < TOKEN_RACE_S:
                    time.sleep(0.1)
                    continue
                repaired = _repair_token(path)
                if repaired is None:
                    time.sleep(0.05)      # another process is repairing it: read theirs
                    continue
                if repaired == "":
                    break
                _token_cache = repaired
                _tighten(path)
                return repaired
            created = _create_token(path)
            if created:
                _token_cache = created
                _tighten(path)
                return created
            time.sleep(0.05)
        _token_cache = secrets.token_urlsafe(32)
        return _token_cache


def _tighten(path: Path) -> None:
    """POSIX: the token is a secret, so the file is 0600 and its folder 0700 (an older
    install or a umask may have left group/other bits)."""
    if os.name == "nt":
        return
    for p, mode in ((path.parent, 0o700), (path, 0o600)):
        try:
            if p.stat().st_mode & 0o077:
                os.chmod(p, mode)
        except OSError:
            pass


def reset_token_cache() -> None:
    """For tests."""
    global _token_cache
    with _token_lock:
        _token_cache = None


# ------------------------------------------------------------------- report function

def report_result_js(port: int = DEFAULT_PORT, token: str = "", rid: str = "") -> str:
    """JS defining reportResult(d): posts String(d) to /result for `rid`.

    PT's Script Engine has no XMLHttpRequest, so (as in packet-tracer-mcp) it asks the
    extension's webview to send it: window.webview.evaluateJavaScriptAsync('...x.send(...)').
    The value goes inside a single-quoted string in that code, so backslash, quote, CR,
    LF and U+2028/9 are escaped; split/join instead of regexes keeps it plain ES3.
    It is used as an expression (`seal` assigns it to a local), never hoisted.
    """
    url = (f"http://127.0.0.1:{int(port)}/result?t={urllib.parse.quote(token, safe='')}"
           f"&rid={urllib.parse.quote(rid, safe='')}")
    url_js = url.replace("\\", "\\\\").replace("'", "\\'")
    return (r"""function reportResult(d){var s=String(d)"""
            r""".split('\\').join('\\\\').split("'").join("\\'")"""
            r""".split('\n').join('\\n').split('\r').join('\\r')"""
            r""".split('\u2028').join('\\u2028').split('\u2029').join('\\u2029');"""
            r"""window.webview.evaluateJavaScriptAsync('var x=new XMLHttpRequest();"""
            r"""x.open(\'POST\',\'""" + url_js.replace("\\", "\\\\").replace("'", "\\'") + r"""\',true);"""
            r"""x.setRequestHeader(\'Content-Type\',\'text/plain\');"""
            r"""x.send(\''+s+'\');')}""")


# ----------------------------------------------------------------------------- host

_LOOPBACK_NAMES = ("127.0.0.1", "localhost", "::1", "[::1]")


def _origin_ok(origin: str | None) -> bool:
    """PT's webview runs under its own scheme (this-sm:); a web page has http(s).
    Refuse a web origin that isn't loopback; allow none, "null" and app schemes."""
    if not origin:
        return True
    o = origin.strip().lower()
    if o == "null":
        return True
    parsed = urllib.parse.urlsplit(o)
    if parsed.scheme not in ("http", "https", "ws", "wss"):
        return True
    return (parsed.hostname or "") in _LOOPBACK_NAMES


class BridgeHost:
    """The HTTP bridge, hosted in this process (a daemon thread)."""

    def __init__(self, port: int = DEFAULT_PORT, token: str | None = None,
                 result_ttl: float = RESULT_TTL_SECONDS, max_queue: int = MAX_QUEUE_ITEMS,
                 longpoll: float = NEXT_LONGPOLL_SECONDS):
        self.port = port
        self._token = token or get_bridge_token()
        self._token_b = self._token.encode("utf-8")
        self.token_id = token_fingerprint(self._token)
        self._queue: Queue[str] = Queue(maxsize=max_queue)
        self._results: dict[str, tuple[str, float]] = {}
        self._cv = threading.Condition()
        self._result_ttl = result_ttl
        self._longpoll = longpoll
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._closed = False
        self._last_poll = 0.0
        self.polls = 0
        self._unauth_count = 0
        self._unauth_last = 0.0
        self._unauth_paths: set[str] = set()
        # Requests that carried NO token at all: the extension's webview is up but its Script
        # Engine half hasn't started (getMcpToken() gave ""), which is not a wrong token.
        self._notoken_count = 0
        self._notoken_last = 0.0
        self._stats = threading.Lock()

    def __repr__(self) -> str:                       # never show the token
        return f"BridgeHost(port={self.port}, running={self._server is not None})"

    # -- state --------------------------------------------------------------

    @property
    def is_connected(self) -> bool:
        return self._last_poll > 0 and time.time() - self._last_poll < CONNECTED_WITHIN_S

    def status_dict(self) -> dict:
        now = time.time()
        with self._stats:
            last, count, paths = self._unauth_last, self._unauth_count, sorted(self._unauth_paths)
            nlast, ncount = self._notoken_last, self._notoken_count
        return {
            "connected": self.is_connected,
            "last_poll_ago": round(now - self._last_poll, 1) if self._last_poll else None,
            "unauth_recent": last > 0 and now - last < UNAUTH_RECENT_S,
            "unauth_count": count,
            "unauth_paths": paths,
            "notoken_recent": nlast > 0 and now - nlast < UNAUTH_RECENT_S,
            "notoken_count": ncount,
            "client_headers": {},
            "token_id": self.token_id,
            "host": "ciscopktrewind",
        }

    # -- results ------------------------------------------------------------

    def _purge_locked(self) -> None:
        now = time.time()
        for rid in [r for r, (_, ts) in self._results.items() if now - ts > self._result_ttl]:
            del self._results[rid]
        if len(self._results) >= MAX_RESULT_ITEMS:
            oldest = sorted(self._results.items(), key=lambda kv: kv[1][1])
            for rid, _ in oldest[: len(self._results) - MAX_RESULT_ITEMS + 1]:
                del self._results[rid]

    def put_result(self, rid: str, body: str) -> None:
        with self._cv:
            self._purge_locked()
            self._results[rid] = (body, time.time())
            self._cv.notify_all()

    def take_result(self, rid: str, wait: float) -> str | None:
        deadline = time.time() + min(max(wait, 0.0), MAX_RESULT_WAIT_SECONDS)
        with self._cv:
            while True:
                self._purge_locked()
                hit = self._results.pop(rid, None)
                if hit is not None:
                    return hit[0]
                remaining = deadline - time.time()
                if remaining <= 0 or self._closed:
                    return None
                self._cv.wait(remaining)

    def queue(self, js: str) -> bool:
        try:
            self._queue.put_nowait(js)
            return True
        except Full:
            return False

    def drain_commands(self) -> list[str]:
        cmds: list[str] = []
        try:
            cmds.append(self._queue.get(timeout=self._longpoll))
        except Empty:
            return cmds
        while len(cmds) < MAX_BATCH_COMMANDS:
            try:
                cmds.append(self._queue.get_nowait())
            except Empty:
                break
        return cmds

    # -- server -------------------------------------------------------------

    def _authorized(self, handler, qs: dict, path: str) -> bool:
        """Host/Origin first (a web page or DNS rebinding: refused, but not counted as a
        token rejection, which would make diagnose say "reload the token"), then the token."""
        if not self._host_ok(handler.headers.get("Host")) or not _origin_ok(handler.headers.get("Origin")):
            return False
        given = (qs.get("t", [""])[0]) or handler.headers.get("X-PT-Token", "")
        if hmac.compare_digest(given.encode("utf-8", "replace"), self._token_b):
            return True
        if given:
            self._note_unauth(path)
        else:
            self._note_notoken()
        return False

    def _host_ok(self, host: str | None) -> bool:
        h = (host or "").strip().lower()
        return h in (f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}")

    def _note_notoken(self) -> None:
        with self._stats:
            self._notoken_count += 1
            self._notoken_last = time.time()

    def _note_unauth(self, path: str) -> None:
        """A WRONG token (a missing one is _note_notoken)."""
        with self._stats:
            self._unauth_count += 1
            self._unauth_last = time.time()
            if len(self._unauth_paths) < 16:
                self._unauth_paths.add(path[:64])

    def start(self) -> None:
        """Bind 127.0.0.1:port and serve. Raises OSError if the port is taken."""
        self._server = _Server(("127.0.0.1", self.port), _Handler)
        self._server.bridge = self
        self.port = self._server.server_address[1]
        self._closed = False
        self._thread = threading.Thread(target=self._server.serve_forever, name="ciscopktrewind-bridge",
                                        daemon=True)
        self._thread.start()

    @property
    def serving(self) -> bool:
        """Started, not stopped, and its accept loop still running."""
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        server, self._server = self._server, None
        with self._cv:
            self._closed = True
            self._cv.notify_all()
        if server is not None:
            server.shutdown()
            server.server_close()


# packet-tracer-mcp's name for the same thing (pt_bridge's `_load` seam uses it).
PTCommandBridge = BridgeHost


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False          # stop() mustn't wait out a client's 60 s /result wait
    request_queue_size = LISTEN_BACKLOG
    # POSIX: SO_REUSEADDR lets us re-host right after a bridge exits (its old connections
    # sit in TIME_WAIT) and still refuses a port someone is listening on. Windows: that
    # option would let two bridges share the port, so ask for exclusive use instead.
    allow_reuse_address = os.name != "nt"
    bridge: BridgeHost

    def server_bind(self):
        if os.name == "nt":
            _bind_exclusive(self, super().server_bind, _listening)
        else:
            super().server_bind()

    def handle_error(self, request, client_address):    # a stalled/odd client: no traceback spam
        pass


_SO_EXCLUSIVEADDRUSE = getattr(socket, "SO_EXCLUSIVEADDRUSE", -5)   # Windows: ~SO_REUSEADDR


def _addr_in_use(exc: OSError) -> bool:
    import errno
    return getattr(exc, "winerror", None) == 10048 or exc.errno in (errno.EADDRINUSE, 10048)


# Windows retries a loopback SYN that was answered with RST before it reports "refused"
# (about 2 s), so a 1 s probe there times out and calls every free port "listening".
_PROBE_TIMEOUT_S = 5.0 if os.name == "nt" else 1.0


def _listening(port: int) -> bool:
    """Does anything accept connections on 127.0.0.1:port? (Unsure counts as yes.)"""
    try:
        socket.create_connection(("127.0.0.1", port), timeout=_PROBE_TIMEOUT_S).close()
        return True
    except ConnectionRefusedError:
        return False
    except OSError:
        return True


def _bind_exclusive(server, plain_bind, listening) -> None:
    """Windows: bind with SO_EXCLUSIVEADDRUSE so no second bridge can share the port. That
    option also refuses a port that only has old TIME_WAIT connections (a bridge that just
    exited); then, if nothing is listening, bind plainly on a fresh socket."""
    server.socket.setsockopt(socket.SOL_SOCKET, _SO_EXCLUSIVEADDRUSE, 1)
    try:
        plain_bind()
        return
    except OSError as exc:
        if not _addr_in_use(exc) or listening(server.server_address[1]):
            raise
    server.socket.close()
    server.socket = socket.socket(server.address_family, server.socket_type)
    plain_bind()


class _Handler(http.server.BaseHTTPRequestHandler):
    server: _Server
    protocol_version = "HTTP/1.0"
    # Socket timeout: a client that stalls, or never sends the body it announced, can't pin
    # a thread. Long polls and /result waits happen server-side, so they aren't affected.
    timeout = HANDLER_TIMEOUT_S

    def _parse(self):
        p = urllib.parse.urlsplit(self.path)
        return p.path, urllib.parse.parse_qs(p.query)

    def do_GET(self):
        b = self.server.bridge
        path, qs = self._parse()
        if path == "/ping":
            if not b._host_ok(self.headers.get("Host")):
                return self._deny(401)
            return self._respond(200, json.dumps({"service": SERVICE, "proto": PROTO, "id": b.token_id}))
        if not b._authorized(self, qs, path):
            return self._deny(401)
        if path == "/next":
            b._last_poll = time.time()          # before the long poll, so we look connected while waiting
            b.polls += 1
            return self._respond(200, "\n".join(b.drain_commands()))
        if path == "/status":
            return self._respond(200, json.dumps(b.status_dict()))
        if path == "/result":
            rid = (qs.get("rid", [""])[0] or "").strip()
            if not rid:
                return self._respond(204, "")
            try:
                wait = float(qs.get("wait", ["9"])[0])
            except ValueError:
                wait = 9.0
            if wait != wait:                    # NaN
                wait = 9.0
            result = b.take_result(rid, wait)
            return self._respond(204, "") if result is None else self._respond(200, result)
        return self._deny(404)

    def do_POST(self):
        b = self.server.bridge
        path, qs = self._parse()
        if not b._authorized(self, qs, path):
            return self._deny(401)
        body = self._read_body()
        if body is None:
            return
        if path == "/result":
            rid = (qs.get("rid", [""])[0] or "").strip()
            if not rid:
                return self._respond(200, "discarded")
            b.put_result(rid, body)
            return self._respond(200, "ok")
        if path == "/queue":
            if body and not b.queue(body):
                return self._deny(503, drain=False)     # body already read
            return self._respond(200, "queued")
        return self._deny(404, drain=False)

    def do_OPTIONS(self):
        self.send_response(200)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _read_body(self) -> str | None:
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            self._deny(400)
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self._deny(413)
            return None
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def _deny(self, code: int, drain: bool = True) -> None:
        try:                                     # drain a small body so the client sees our code
            length = int(self.headers.get("Content-Length", 0) or 0) if drain else 0
        except ValueError:
            length = 0
        if 0 < length <= 65536:
            try:
                self.rfile.read(length)
            except OSError:
                pass
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def _respond(self, code: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        if code != 204:
            self.send_header("Content-Length", str(len(data)))
        self._cors()
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _cors(self) -> None:
        # The webview reads replies cross-origin (this-sm: -> http://127.0.0.1); the token,
        # not CORS, is what keeps other pages out.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-PT-Token")

    def log_message(self, format, *args):       # never log (URLs carry the token)
        pass
