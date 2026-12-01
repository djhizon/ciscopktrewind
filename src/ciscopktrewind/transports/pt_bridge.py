"""Reach Packet Tracer through Mats2208's bridge (optional extra: ciscopktrewind[pt]).

packet-tracer-mcp is imported only here, only when a `pt` command runs, so the
core library keeps zero dependencies. His code owns the bridge and its token;
ciscopktrewind passes the token only to the bridge on 127.0.0.1 and never stores,
prints or logs it.

`connect()` uses the bridge his MCP server is already running if there is one;
otherwise it hosts one (his PTCommandBridge) inside this process. Either way it
waits until Packet Tracer's MCP Control Center extension is connected.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable

from . import TransportError

INSTALL_HINT = ("live Packet Tracer commands need the [pt] extra: "
                'pipx install --force "ciscopktrewind[pt] @ git+https://github.com/djhizon/ciscopktrewind"')


def _load():
    """His bridge modules, or a clear error if the extra isn't installed."""
    try:
        from packet_tracer_mcp.infrastructure.execution import bridge_token, live_bridge
    except ImportError:
        raise TransportError(INSTALL_HINT) from None
    return live_bridge, bridge_token


def _get(url: str, timeout: float) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except (urllib.error.URLError, OSError):
        return 0, ""


def _post(url: str, body: str, timeout: float) -> int:
    req = urllib.request.Request(url, data=body.encode("utf-8"), method="POST",
                                 headers={"Content-Type": "text/plain"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError):
        return 0


class BridgeSender:
    """A `send_and_wait(js, timeout)` callable for PTTransport."""

    def __init__(self, port: int, token: str, report_result_js: Callable[..., str], hosted=None):
        self.port = port
        self._base = f"http://127.0.0.1:{port}"
        self._t = urllib.parse.quote(token, safe="")
        self._token = token
        self._report = report_result_js
        self.hosted = hosted                 # the bridge we started, if any (kept alive with us)

    def __repr__(self) -> str:               # never show the token
        return f"BridgeSender(port={self.port}, hosted={self.hosted is not None})"

    def __call__(self, js: str, timeout: float) -> str | None:
        rid = f"ciscopktrewind-{uuid.uuid4().hex}"   # unique per call: a late reply can't be misread
        body = (self._report(self.port, self._token, rid)
                + ";try{" + js + "}catch(__e){reportResult('PT_ERROR: '+__e);}")
        if _post(f"{self._base}/queue?t={self._t}", body, 5.0) != 200:
            return None
        status, text = _get(f"{self._base}/result?t={self._t}&rid={rid}&wait={timeout}", timeout + 5.0)
        return text if status == 200 else None

    def close(self) -> None:
        if self.hosted is not None:
            self.hosted.stop()
            self.hosted = None


def connect(port: int | None = None, wait_for_pt: float = 20.0, poll: float = 0.5,
            host_if_missing: bool = True) -> BridgeSender:
    live_bridge, bridge_token = _load()
    port = port or live_bridge.DEFAULT_PORT
    token = bridge_token.get_bridge_token()
    base = f"http://127.0.0.1:{port}"
    t = urllib.parse.quote(token, safe="")

    hosted = None
    status, _ = _get(f"{base}/ping", 1.0)
    if status == 0:
        if not host_if_missing:
            raise TransportError("no Packet Tracer bridge is running")
        hosted = live_bridge.PTCommandBridge(port=port)
        try:
            hosted.start()
        except OSError as exc:
            raise TransportError(f"couldn't start the bridge on port {port}: {exc.strerror}") from None

    deadline = time.monotonic() + wait_for_pt
    while True:
        status, text = _get(f"{base}/status?t={t}", 2.0)
        if status == 401:
            _stop(hosted)
            raise TransportError("the bridge on this port rejected our token (a different "
                                 "packet-tracer-mcp install?); restart it or reload the token in PT")
        if status == 200:
            try:
                if json.loads(text).get("connected"):
                    return BridgeSender(port, token, live_bridge.report_result_js, hosted)
            except ValueError:
                pass
        if time.monotonic() >= deadline:
            _stop(hosted)
            raise TransportError("Packet Tracer isn't connected: open it, then Extensions > "
                                 "MCP BUILDER (if it says offline: Tools > Reload token)")
        time.sleep(poll)


def _stop(bridge) -> None:
    if bridge is not None:
        bridge.stop()
