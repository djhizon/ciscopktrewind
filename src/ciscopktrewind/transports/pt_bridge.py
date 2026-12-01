"""Reach Packet Tracer through the MCP Control Center extension (built in, stdlib only).

The extension inside PT (Mats2208's, which `setup` installs pinned by sha256) polls an
HTTP bridge on 127.0.0.1:54321. `connect()` uses a bridge that is already running (his
MCP server's, or another ciscopktrewind's) when it answers with our token; otherwise it
hosts one in this process (`bridge_host.BridgeHost`). Nothing imports packet-tracer-mcp;
an old install that still has it keeps working, because both share the same token file
and protocol.

Every request is sealed (`seal`) and enveloped (`guard.envelope`), and every reply is
checked against its request id: a reply for another request is dropped, never parsed.
A request whose reply didn't arrive is never sent again; its late reply can still be
collected by the same rid (`BridgeSender.collect`).

The token goes only to the bridge on 127.0.0.1; it is never stored by us, printed or logged.
Loopback calls ignore proxy settings (HTTP_PROXY and friends).
"""

from __future__ import annotations

import errno
import hashlib
import http.client
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable

from . import TransportError
from . import guard as _guard
# Looked up on the module at call time (not imported by name), so a reloaded guard
# module can't leave us catching a stale MisdeliveredReply class.

# Repurposed in 0.3: the connector is built in, so the only thing to install is the
# extension inside Packet Tracer.
INSTALL_HINT = ("the Packet Tracer extension isn't set up yet: run  ciscopktrewind setup  "
                "then open Packet Tracer and Extensions > MCP BUILDER")

REFUSED = -1          # _get/_post status: nothing listens on the port (so nothing was queued)

# Plain-words causes, one per rung of the diagnosis ladder.
DIAG_OK = "Packet Tracer is connected."
DIAG_PORT_TAKEN = ("Another program is using port {port}, so the Packet Tracer bridge can't start. "
                   "Close that program (or restart the computer), then try again.")
DIAG_FOREIGN_TOKEN = ("A Packet Tracer bridge is running on port {port} with a different token. "
                      "Restart your AI agent (or the other ciscopktrewind), then try again.")
DIAG_PT_NOT_RUNNING = "Packet Tracer isn't running. Open it, then choose Extensions > MCP BUILDER."
DIAG_NOT_OPENED = ("Packet Tracer hasn't connected. Open Packet Tracer, then choose "
                   "Extensions > MCP BUILDER.")
DIAG_PANEL_CLOSED = ("The MCP Control Center window was closed. In Packet Tracer, choose "
                     "Extensions > MCP BUILDER to open it again.")
DIAG_NO_KEY = ("Packet Tracer's extension didn't finish starting (it isn't sending its key). Look for a "
               "dialog in Packet Tracer and answer it (choose to enable MCP-Control-Center), or quit "
               "and reopen Packet Tracer.")
DIAG_TOKEN_REJECTED = ("Packet Tracer reached the bridge but its token was rejected. In the "
                       "MCP Control Center, choose Tools > Reload token.")


class NoReply(TransportError):
    """No reply in time. The request may still run (or have run): never re-send it.
    `collect(rid)` can still pick up its late reply for about a minute."""

    def __init__(self, rid: str, message: str = "no reply from Packet Tracer"):
        super().__init__(message)
        self.rid = rid


def _load():
    """The bridge pieces (host class, report function, token). A seam for tests; these
    used to come from packet-tracer-mcp and now live in bridge_host."""
    from . import bridge_host
    return bridge_host, bridge_host


# Loopback never goes through a proxy, whatever HTTP_PROXY/ALL_PROXY say.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _refused(exc: BaseException) -> bool:
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, ConnectionRefusedError):
        return True
    return isinstance(reason, OSError) and reason.errno in (errno.ECONNREFUSED, 10061)


def _get(url: str, timeout: float) -> tuple[int, str]:
    try:
        with _OPENER.open(url, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
        return (REFUSED if _refused(e) else 0), ""


def _post(url: str, body: str, timeout: float) -> int:
    req = urllib.request.Request(url, data=body.encode("utf-8"), method="POST",
                                 headers={"Content-Type": "text/plain"})
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
        return REFUSED if _refused(e) else 0


def _down(status: int) -> bool:
    return status in (0, REFUSED)


def seal(report_fn: str, js: str) -> str:
    """One request, in its own scope.

    The bridge runs every queued request in ONE script (one runCode per batch). Its
    `function reportResult(d){...rid...}` is a declaration, hoisted to the top of that
    script, so with two requests in a batch the last one wins and both report under
    one rid: one caller never gets an answer, the other may get the wrong client's
    reply (spike S13b: 10 lost + 6 crossed of 80 with two clients; 0 + 0 sealed).
    Here reportResult is a local of an IIFE, as are our `var`s and helper functions,
    so nothing leaks between requests. Globals we mean to keep (`__crwSave`) are
    assigned without `var`, so they still persist.
    """
    return ("(function(){var reportResult=" + report_fn + ";try{" + js
            + "}catch(__e){reportResult('PT_ERROR: '+__e);}})();")


def _fingerprint(token: str) -> str:
    """The token's public fingerprint, as /ping shows it (sha256, first 16 hex)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def _ping(base: str, token: str, timeout: float = 1.0) -> str:
    """Who holds the port, asked WITHOUT the token: "none" (nothing listens), "ours" (a
    bridge with our token's fingerprint), "foreign" (a bridge with another token) or
    "other" (something that isn't a bridge). The token is only ever sent to "ours"."""
    status, text = _get(f"{base}/ping", timeout)
    if _down(status):
        return "none"
    if status != 200:
        return "other"
    try:
        doc = json.loads(text)
    except ValueError:
        return "other"
    if not isinstance(doc, dict) or doc.get("service") != "pt-mcp-bridge":
        return "other"
    return "ours" if doc.get("id") == _fingerprint(token) else "foreign"


FOREIGN_TOKEN = ("the bridge on this port rejected our token (it uses a different one: another "
                 "packet-tracer-mcp install?); restart it, then try again")


def _find_or_host(base: str, port: int, token: str, factory, host: bool = True):
    """Join the bridge on `port` if it is ours (returns None), else host one (returns it).
    Two programs may race to host: the loser of the bind joins the winner."""
    kind = _ping(base, token)
    if kind == "ours":
        return None
    if kind == "foreign":
        raise TransportError(FOREIGN_TOKEN)
    if kind == "other":
        raise TransportError(DIAG_PORT_TAKEN.format(port=port))
    if not host:
        raise TransportError("no Packet Tracer bridge is running")
    try:
        hosted = factory(port=port, token=token)
    except Exception as exc:                 # noqa: BLE001 - e.g. a bad token override
        raise TransportError(f"couldn't set up the bridge: {exc}") from None
    try:
        hosted.start()
    except OSError as exc:
        again = _ping(base, token)
        if again == "ours":
            return None
        if again == "foreign":
            raise TransportError(FOREIGN_TOKEN) from None
        raise TransportError(f"couldn't start the bridge on port {port}: {exc.strerror}") from None
    return hosted


# The bridge caps one /result wait at 60 s; longer calls re-collect the same rid in pieces.
RESULT_PIECE_S = 55.0


def _await(base: str, t: str, rid: str, timeout: float) -> tuple[int, str]:
    """GET /result for `rid` until a reply or `timeout` s pass, in pieces of at most
    RESULT_PIECE_S. Only ever re-collects; never re-sends."""
    deadline = time.monotonic() + max(timeout, 0.0)
    q = urllib.parse.quote(rid, safe="")
    while True:
        piece = max(0.0, min(RESULT_PIECE_S, deadline - time.monotonic()))
        started = time.monotonic()
        status, text = _get(f"{base}/result?t={t}&rid={q}&wait={piece:.3f}", piece + 5.0)
        if status != 204 or time.monotonic() >= deadline - 0.05:
            return status, text
        if time.monotonic() - started < min(piece, 1.0) / 2:
            time.sleep(0.2)                  # a bridge that answers 204 at once: don't spin


class BridgeSender:
    """A `send_and_wait(js, timeout)` callable for PTTransport, plus enveloped calls."""

    def __init__(self, port: int, token: str, report_result_js: Callable[..., str], hosted=None,
                 host_factory: Callable[..., object] | None = None):
        self.port = port
        self._base = f"http://127.0.0.1:{port}"
        self._t = urllib.parse.quote(token, safe="")
        self._token = token
        self._report = report_result_js
        self.hosted = hosted                 # the bridge we started, if any (kept alive with us)
        self._host_factory = host_factory
        self._lock = threading.Lock()
        self.rehosts = 0

    def __repr__(self) -> str:               # never show the token
        return f"BridgeSender(port={self.port}, hosted={self.hosted is not None})"

    # -- building blocks ----------------------------------------------------

    def _wrap(self, js: str, rid: str) -> str:
        return seal(self._report(self.port, self._token, rid), _guard.envelope(js, rid))

    def send(self, js: str) -> str:
        """Queue one sealed, enveloped request; return its rid. Raises TransportError when it
        certainly wasn't queued, NoReply when that is unknown (e.g. a timeout mid-POST)."""
        rid = f"ciscopktrewind-{uuid.uuid4().hex}"   # unique per call: a late reply can't be misread
        body = self._wrap(js, rid)
        status = _post(f"{self._base}/queue?t={self._t}", body, 5.0)
        if status == REFUSED:
            # Nothing listens any more (the bridge's host exited), so nothing was queued:
            # host a new bridge (or join one that just appeared) and queue it there, once.
            self._rehost()
            status = _post(f"{self._base}/queue?t={self._t}", body, 5.0)
        if status == 200:
            return rid
        if status == 0:
            raise NoReply(rid, "the bridge didn't answer while queueing; the request may still run")
        if status == REFUSED:
            raise TransportError("the Packet Tracer bridge stopped and couldn't be restarted")
        if status == 401:
            raise TransportError("the bridge rejected our token (a different packet-tracer-mcp "
                                 "install?); restart it or choose Tools > Reload token in PT")
        raise TransportError(f"the bridge refused the request (HTTP {status})")

    def collect(self, rid: str, wait: float):
        """The data of `rid`'s reply, waiting up to `wait` s (any length). Also picks up a
        late reply to an earlier call. Raises NoReply, MisdeliveredReply or TransportError."""
        status, text = _await(self._base, self._t, rid, wait)
        if status != 200:
            raise NoReply(rid)
        return _guard.open_envelope(text, rid)

    def request(self, js: str, timeout: float):
        """Run `js` (which calls reportResult(x) once) and return x, checked against our
        rid. On NoReply the request is NOT re-sent; collect(e.rid, ...) may get it later."""
        return self.collect(self.send(js), timeout)

    # -- PTTransport's callable ---------------------------------------------

    def __call__(self, js: str, timeout: float) -> str | None:
        """The reply text, "PT_ERROR: ..." when PT raised, or None when no reply (or a
        reply that wasn't ours) arrived."""
        try:
            rid = self.send(js)
        except TransportError:               # includes NoReply: unknown, and never re-sent
            return None
        status, text = _await(self._base, self._t, rid, timeout)
        if status != 200:
            return None
        try:
            data = _guard.open_envelope(text, rid)
        except _guard.MisdeliveredReply:
            return None
        except TransportError as e:
            return "PT_ERROR: " + str(e)
        return data if isinstance(data, str) else json.dumps(data)

    # -- reconnect ----------------------------------------------------------

    def _rehost(self) -> None:
        """The bridge we used is gone: join one that appeared, or host our own."""
        with self._lock:
            if getattr(self.hosted, "serving", False):
                # Our own bridge is still up: the refusal was transient (e.g. a full accept
                # backlog). Stopping it would drop its queue and the replies it holds; the
                # caller just queues once more.
                return
            if self._host_factory is None:
                if _ping(self._base, self._token) == "ours":
                    return
                raise TransportError("the Packet Tracer bridge stopped")
            old, self.hosted = self.hosted, None
            if old is not None:
                try:
                    old.stop()
                except Exception:            # noqa: BLE001 - it is already dead
                    pass
            hosted = _find_or_host(self._base, self.port, self._token, self._host_factory)
            if hosted is not None:
                self.hosted = hosted
                self.rehosts += 1

    def close(self) -> None:
        if self.hosted is not None:
            self.hosted.stop()
            self.hosted = None


def _cause(doc: dict, pt_running: bool | None = None) -> str:
    """One plain-words cause from a bridge's /status document."""
    if doc.get("connected"):
        return DIAG_OK
    if doc.get("notoken_recent"):
        return DIAG_NO_KEY
    if doc.get("unauth_recent"):
        return DIAG_TOKEN_REJECTED
    if pt_running is False:
        return DIAG_PT_NOT_RUNNING
    if doc.get("last_poll_ago") is not None:
        return DIAG_PANEL_CLOSED
    return DIAG_NOT_OPENED


def connect(port: int | None = None, wait_for_pt: float = 20.0, poll: float = 0.5,
            host_if_missing: bool = True) -> BridgeSender:
    live_bridge, bridge_token = _load()
    port = port or live_bridge.DEFAULT_PORT
    try:
        token = bridge_token.get_bridge_token()
    except RuntimeError as exc:              # an unusable PT_MCP_BRIDGE_TOKEN override
        raise TransportError(str(exc)) from None
    base = f"http://127.0.0.1:{port}"
    t = urllib.parse.quote(token, safe="")
    factory = getattr(live_bridge, "PTCommandBridge", None)

    hosted = _find_or_host(base, port, token, factory, host_if_missing)

    deadline = time.monotonic() + wait_for_pt
    last: dict = {}
    while True:
        status, text = _get(f"{base}/status?t={t}", 2.0)
        if status == 401:
            _stop(hosted)
            raise TransportError("the bridge on this port rejected our token (a different "
                                 "packet-tracer-mcp install?); restart it or reload the token in PT")
        if status == 200:
            try:
                last = json.loads(text)
                if last.get("connected"):
                    return BridgeSender(port, token, live_bridge.report_result_js, hosted, factory)
            except (ValueError, AttributeError):
                last = {}
        if time.monotonic() >= deadline:
            _stop(hosted)
            cause = _cause(last) if isinstance(last, dict) else DIAG_NOT_OPENED
            if cause in (DIAG_OK, DIAG_NOT_OPENED):
                cause = ("Packet Tracer isn't connected: open it, then Extensions > "
                         "MCP BUILDER (if it says offline: Tools > Reload token)")
            raise TransportError(cause)
        time.sleep(poll)


def diagnose(port: int | None = None, wait: float = 5.0, pt_running: bool | None = None) -> str:
    """Why Packet Tracer isn't reachable, as one plain sentence (DIAG_*), or DIAG_OK.

    The ladder: port held by something else (we can't host) > a bridge with another
    token > the extension sends no token (didn't finish starting) > its token rejected > PT not running (when the caller knows,
    `pt_running=False`) > panel closed (it polled before, not lately) > never opened.
    With no bridge running, hosts one for up to `wait` s to see whether PT finds it.
    """
    live_bridge, bridge_token = _load()
    port = port or live_bridge.DEFAULT_PORT
    base = f"http://127.0.0.1:{port}"
    try:
        token = bridge_token.get_bridge_token()
    except Exception:                        # noqa: BLE001 - a bad env override
        return DIAG_FOREIGN_TOKEN.format(port=port)
    t = urllib.parse.quote(token, safe="")

    kind = _ping(base, token)
    if kind == "other":
        return DIAG_PORT_TAKEN.format(port=port)
    if kind == "foreign":
        return DIAG_FOREIGN_TOKEN.format(port=port)
    hosted = None
    if kind == "none":
        try:
            hosted = _find_or_host(base, port, token, live_bridge.PTCommandBridge)
        except TransportError as exc:
            return (DIAG_FOREIGN_TOKEN if str(exc) == FOREIGN_TOKEN else DIAG_PORT_TAKEN).format(port=port)
    try:
        deadline = time.monotonic() + (wait if hosted is not None else 0.0)
        while True:
            status, text = _get(f"{base}/status?t={t}", 2.0)
            if status == 401:
                return DIAG_FOREIGN_TOKEN.format(port=port)
            last = {}
            if status == 200:
                try:
                    last = json.loads(text)
                except ValueError:
                    last = {}
            if not isinstance(last, dict):
                last = {}
            cause = _cause(last, pt_running)
            if cause in (DIAG_OK, DIAG_NO_KEY, DIAG_TOKEN_REJECTED) or time.monotonic() >= deadline:
                return cause
            time.sleep(0.25)
    finally:
        _stop(hosted)


def _stop(bridge) -> None:
    if bridge is not None:
        bridge.stop()
