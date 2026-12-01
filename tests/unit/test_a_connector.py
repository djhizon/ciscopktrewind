"""Package A: the client against our host, a fake extension, and misbehaving bridges.
Offline: random ports, a test token, no Packet Tracer."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

from ciscopktrewind.transports import TransportError, pt_bridge
from ciscopktrewind.transports.bridge_host import BridgeHost
from ciscopktrewind.transports.guard import MisdeliveredReply, guarded
from ciscopktrewind.transports.pt_bridge import NoReply
from test_a_support import (NODE_START_S, OTHER_TOKEN, TOKEN, NodeExtension, StubPT, echo_js, envelope_reply, free_port,
                            isolate_token, needs_node, wait_until)


@pytest.fixture(autouse=True)
def _token(monkeypatch, tmp_path):
    yield from isolate_token(monkeypatch, tmp_path)


@pytest.fixture
def port():
    return free_port()


class Rig:
    """connect() hosting its own bridge on a random port, with a stub extension."""

    def __init__(self, port, behave=None):
        self.stub = StubPT(port, behave=behave)
        self.stub.start()
        self.sender = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
        self.host = self.sender.hosted
        self.host._longpoll = 0.2                    # quick teardown; production keeps 2 s
        self.queued: list[str] = []
        real = self.host.queue

        def counting(js):
            self.queued.append(js)
            return real(js)
        self.host.queue = counting

    def close(self):
        self.stub.stop()
        self.sender.close()


@pytest.fixture
def rig(port):
    made = []

    def make(behave=None):
        r = Rig(port, behave)
        made.append(r)
        return r
    yield make
    for r in made:
        r.close()


# ---------------------------------------------------------------- end to end

def test_connect_hosts_a_bridge_and_round_trips(rig):
    r = rig()
    assert r.host is not None
    assert r.sender("reportResult(%s);" % json.dumps("ECHO:plain"), 5) == "plain"
    assert r.sender.request(echo_js("again"), 5) == "again"
    assert r.stub.seen == ["plain", "again"]


def test_connect_uses_an_existing_bridge_without_hosting(port):
    other = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    other.start()
    stub = StubPT(port)
    stub.start()
    try:
        s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
        assert s.hosted is None
        assert s.request(echo_js("x"), 5) == "x"
        s.close()                                   # doesn't stop someone else's bridge
        assert other._server is not None
    finally:
        stub.stop()
        other.stop()


def test_connect_refuses_a_bridge_with_another_token(port):
    other = BridgeHost(port=port, token=OTHER_TOKEN, longpoll=0.2)
    other.start()
    try:
        with pytest.raises(TransportError, match="rejected our token"):
            pt_bridge.connect(port=port, wait_for_pt=1, poll=0.05)
    finally:
        other.stop()


def test_connect_gives_up_and_stops_its_bridge_when_pt_never_polls(port):
    with pytest.raises(TransportError, match="MCP BUILDER"):
        pt_bridge.connect(port=port, wait_for_pt=0.3, poll=0.05)
    # the port is free again
    h = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    h.start()
    h.stop()


@needs_node
def test_end_to_end_with_the_node_extension_and_guarded_ops(port, tmp_path):
    ext = NodeExtension(tmp_path, port, seconds=90)       # keeps polling through a slow CI runner
    try:
        s = pt_bridge.connect(port=port, wait_for_pt=NODE_START_S, poll=0.05)
        assert s("reportResult('hello \\'world\\'\\n');", 10) == "hello 'world'\n"
        assert s("reportResult({a:1});", 10) == '{"a": 1}'
        assert s("null.x;", 10).startswith("PT_ERROR: ")
        op = ("if(typeof __n==='undefined'){__n=0;}__n++;"
              "reportResult({outcome:'applied',detail:'n='+__n});")
        far = int(time.time() * 1000) + 60_000
        first = s.request(guarded(op, "op-e2e", far), 10)
        again = s.request(guarded(op, "op-e2e", far), 10)          # a duplicate delivery
        assert first == {"outcome": "applied", "detail": "n=1", "op_id": "op-e2e"}
        assert again == dict(first, duplicate=True)
        assert s.request("reportResult(__n);", 10) == 1             # ran once
        past = int(time.time() * 1000) - 1
        assert s.request(guarded(op, "op-late", past), 10)["outcome"] == "expired"
        assert s.request("reportResult(__n);", 10) == 1
        # concurrent callers, one batch: each gets its own answer
        out = {}

        def call(i):
            out[i] = s.request("reportResult(%d);" % i, 10)
        ts = [threading.Thread(target=call, args=(i,)) for i in range(12)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        assert out == {i: i for i in range(12)}
        s.close()
    finally:
        ext.stop()


# ------------------------------------------------------- misbehaving deliveries

def test_delayed_reply_is_not_resent_and_can_be_collected_late(rig):
    r = rig(lambda rid, p: [(rid, envelope_reply(rid, p), 1.0)])
    assert r.sender(echo_js("slow"), 0.2) is None
    with pytest.raises(NoReply) as e:
        r.sender.request(echo_js("slow2"), 0.2)
    assert r.sender.collect(e.value.rid, 5) == "slow2"            # same rid, no re-send
    time.sleep(1.2)
    assert r.stub.seen == ["slow", "slow2"]
    assert len(r.queued) == 2


def test_duplicate_replies_never_leak_into_the_next_call(rig):
    r = rig(lambda rid, p: [(rid, envelope_reply(rid, p), 0.0), (rid, envelope_reply(rid, p + "-dup"), 0.05)])
    assert r.sender.request(echo_js("a"), 5) == "a"
    time.sleep(0.2)
    assert r.sender.request(echo_js("b"), 5) == "b"


def test_reordered_replies_each_reach_their_caller(rig):
    r = rig()
    r.stub.reverse = True
    out, go = {}, threading.Barrier(6)

    def call(i):
        go.wait()
        out[i] = r.sender.request(echo_js(f"v{i}"), 5)
    ts = [threading.Thread(target=call, args=(i,)) for i in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert out == {i: f"v{i}" for i in range(6)}


def test_cross_delivered_replies_are_dropped_never_parsed(rig):
    # Two requests in one batch, each reply posted under the OTHER's rid (what the
    # hoisting bug did); the envelopes still name the request they answer.
    batch = []

    def swap(rid, p):
        batch.append((rid, p))
        if len(batch) < 2:
            return []
        (ra, pa), (rb, pb) = batch
        return [(rb, envelope_reply(ra, "MUTATED-" + pa), 0.0), (ra, envelope_reply(rb, "MUTATED-" + pb), 0.0)]
    r = rig(swap)
    r.stub.hold.set()
    assert wait_until(lambda: r.stub.holding)                      # its current long poll ended
    a = r.sender.send(echo_js("one"))
    b = r.sender.send(echo_js("two"))
    r.stub.hold.clear()
    for rid in (a, b):
        with pytest.raises(MisdeliveredReply):
            r.sender.collect(rid, 5)
    assert r.stub.batches[-1] == 2
    assert r.stub.seen == ["one", "two"] and len(r.queued) == 2    # nothing re-sent


@pytest.mark.parametrize("body", ["PT_ERROR: x", '"plain"', "hello", "{}", "null"])
def test_non_envelope_replies_are_dropped(rig, body):
    r = rig(lambda rid, p: [(rid, body, 0.0)])
    assert r.sender(echo_js("q"), 2) is None
    with pytest.raises(MisdeliveredReply):
        r.sender.request(echo_js("q2"), 2)
    assert len(r.queued) == 2


def test_error_envelope_maps_to_pt_error_and_transport_error(rig):
    r = rig(lambda rid, p: [(rid, envelope_reply(rid, "ReferenceError: nope", ok=False), 0.0)])
    assert r.sender(echo_js("e"), 2) == "PT_ERROR: Packet Tracer reported an error: ReferenceError: nope"
    with pytest.raises(TransportError, match="ReferenceError"):
        r.sender.request(echo_js("e2"), 2)


class FlakyBridge:
    """A fake bridge at the HTTP-function level: /queue may time out after queueing."""

    def __init__(self, monkeypatch, queue_status):
        self.posts = []
        self.queue_status = queue_status
        monkeypatch.setattr(pt_bridge, "_post", self.post)
        monkeypatch.setattr(pt_bridge, "_get", lambda url, timeout: (204, ""))

    def post(self, url, body, timeout):
        self.posts.append(url)
        return self.queue_status


@pytest.mark.parametrize("status", [0, 401, 503, 500])
def test_an_unclear_queue_failure_is_never_retried(monkeypatch, status):
    fake = FlakyBridge(monkeypatch, status)
    s = pt_bridge.BridgeSender(1, TOKEN, lambda *a: "function(d){}")
    assert s("reportResult(1)", 0.1) is None
    with pytest.raises(NoReply if status == 0 else TransportError):
        s.request("reportResult(1)", 0.1)
    assert len(fake.posts) == 2                                     # one POST per call


def test_a_refused_queue_is_retried_exactly_once_after_rehosting(monkeypatch):
    # Refused = nothing listens, so nothing was queued: re-host and queue it once more.
    fake = FlakyBridge(monkeypatch, pt_bridge.REFUSED)
    s = pt_bridge.BridgeSender(1, TOKEN, lambda *a: "function(d){}")
    rehosts = []
    monkeypatch.setattr(s, "_rehost", lambda: rehosts.append(1))
    assert s("reportResult(1)", 0.1) is None
    with pytest.raises(TransportError, match="stopped"):
        s.request("reportResult(1)", 0.1)
    assert len(fake.posts) == 4 and len(rehosts) == 2               # 2 POSTs per call, never 3
    bodies = []
    monkeypatch.setattr(pt_bridge, "_post", lambda url, body, t: (bodies.append(body), pt_bridge.REFUSED)[1])
    with pytest.raises(TransportError):
        s.send("reportResult(2)")
    assert len(bodies) == 2 and bodies[0] == bodies[1]              # the same request, same rid


# ------------------------------------------------------------------- proxies

def test_loopback_ignores_proxy_environment(rig, monkeypatch):
    dead = "http://127.0.0.1:9"
    for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(k, dead)
    for k in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(k, raising=False)
    r = rig()
    # control: a default opener does try the (dead) proxy
    with pytest.raises((urllib.error.URLError, OSError)):
        urllib.request.build_opener().open(f"http://127.0.0.1:{r.host.port}/ping", timeout=2)
    assert r.sender.request(echo_js("through"), 5) == "through"


# ------------------------------------------------------------- reconnect / re-host

def test_rehosts_when_the_bridge_it_used_goes_away(port):
    theirs = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    theirs.start()
    stub = StubPT(port)
    stub.start()
    try:
        s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
        assert s.hosted is None and s.request(echo_js("before"), 5) == "before"
        theirs.stop()                                         # their process exited
        assert s.request(echo_js("after"), 10) == "after"     # re-hosted; the extension came back
        assert s.hosted is not None and s.rehosts == 1
        assert stub.seen == ["before", "after"]
        assert s.request(echo_js("steady"), 5) == "steady" and s.rehosts == 1
        s.close()
    finally:
        stub.stop()
        theirs.stop()


def test_joins_a_bridge_someone_else_rehosted(port):
    first = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    first.start()
    stub = StubPT(port)
    stub.start()
    try:
        s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
        first.stop()
        second = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
        second.start()
        assert s.request(echo_js("x"), 10) == "x"
        assert s.hosted is None and s.rehosts == 0
        second.stop()
    finally:
        stub.stop()
        first.stop()


def test_a_reply_lost_with_its_host_is_unknown_not_resent(port):
    theirs = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    theirs.start()
    stub = StubPT(port, behave=lambda rid, p: [])                # PT runs it, never answers
    stub.start()
    try:
        s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
        threading.Timer(0.5, theirs.stop).start()
        with pytest.raises(NoReply):
            s.request(echo_js("mutation"), 5)
        time.sleep(0.3)
        assert stub.seen == ["mutation"]                          # sent once, never again
        s.close()
    finally:
        stub.stop()
        theirs.stop()


def test_rehost_on_a_port_taken_by_something_else_says_so(port):
    import http.server
    theirs = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    theirs.start()
    stub = StubPT(port)
    stub.start()
    try:
        s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
    finally:
        stub.stop()
    theirs.stop()
    squatter = http.server.HTTPServer(("127.0.0.1", port), http.server.BaseHTTPRequestHandler)
    threading.Thread(target=squatter.serve_forever, daemon=True).start()
    try:
        assert s("reportResult(1)", 1) is None
        with pytest.raises(TransportError):
            s.request("reportResult(1)", 1)
    finally:
        squatter.shutdown()
        squatter.server_close()


# ---------------------------------------------------------------- diagnosis

def test_diagnose_port_taken_by_something_else(port):
    import http.server
    squatter = http.server.HTTPServer(("127.0.0.1", port), http.server.BaseHTTPRequestHandler)
    threading.Thread(target=squatter.serve_forever, daemon=True).start()
    try:
        assert pt_bridge.diagnose(port=port, wait=0.2) == pt_bridge.DIAG_PORT_TAKEN.format(port=port)
    finally:
        squatter.shutdown()
        squatter.server_close()


def test_diagnose_port_held_by_a_non_http_listener(port):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", port))
    s.listen(1)
    try:
        assert pt_bridge.diagnose(port=port, wait=0.2) == pt_bridge.DIAG_PORT_TAKEN.format(port=port)
    finally:
        s.close()


def test_diagnose_never_polled_and_pt_not_running(port):
    assert pt_bridge.diagnose(port=port, wait=0.3) == pt_bridge.DIAG_NOT_OPENED
    assert pt_bridge.diagnose(port=port, wait=0.3, pt_running=False) == pt_bridge.DIAG_PT_NOT_RUNNING
    h = BridgeHost(port=port, token=TOKEN, longpoll=0.2)                        # and it left nothing running
    h.start()
    h.stop()


def test_diagnose_connected_while_hosting_temporarily(port):
    stub = StubPT(port)
    stub.start()
    try:
        assert pt_bridge.diagnose(port=port, wait=5) == pt_bridge.DIAG_OK
    finally:
        stub.stop()


def test_diagnose_panel_closed(port):
    h = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    h.start()
    try:
        h._last_poll = time.time() - 120                          # polled, then the window closed
        assert pt_bridge.diagnose(port=port) == pt_bridge.DIAG_PANEL_CLOSED
    finally:
        h.stop()


def test_diagnose_extension_token_rejected(port):
    h = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    h.start()
    stub = StubPT(port, token=OTHER_TOKEN)
    stub.start()
    try:
        assert wait_until(lambda: h.status_dict()["unauth_recent"])
        assert pt_bridge.diagnose(port=port) == pt_bridge.DIAG_TOKEN_REJECTED
    finally:
        stub.stop()
        h.stop()


def test_diagnose_bridge_with_another_token(port):
    h = BridgeHost(port=port, token=OTHER_TOKEN, longpoll=0.2)
    h.start()
    try:
        assert pt_bridge.diagnose(port=port) == pt_bridge.DIAG_FOREIGN_TOKEN.format(port=port)
    finally:
        h.stop()


def test_diagnosis_messages_name_the_fix():
    assert "MCP BUILDER" in pt_bridge.DIAG_NOT_OPENED and "MCP BUILDER" in pt_bridge.DIAG_PANEL_CLOSED
    assert "Reload token" in pt_bridge.DIAG_TOKEN_REJECTED and "closed" in pt_bridge.DIAG_PANEL_CLOSED
    assert "setup" in pt_bridge.INSTALL_HINT and "[pt]" not in pt_bridge.INSTALL_HINT


# ------------------------------------------------------ old installs, no import

def test_nothing_imports_packet_tracer_mcp(port, tmp_path):
    code = f"""
import sys, builtins
real = builtins.__import__
def guard(name, *a, **k):
    if name.startswith("packet_tracer_mcp"):
        raise AssertionError("imported " + name)
    return real(name, *a, **k)
builtins.__import__ = guard
from ciscopktrewind.transports import pt_bridge, bridge_host, guard as g, pt
print(pt_bridge.diagnose(port={port}, wait=0.1))
print(any(m.startswith("packet_tracer_mcp") for m in sys.modules))
"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                         env={**__import__("os").environ})
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip().splitlines()[-1] == "False"


def test_works_against_packet_tracer_mcps_own_bridge(port, monkeypatch):
    # An old install's MCP server hosting the bridge: we join it, sealed and enveloped.
    lb = pytest.importorskip("packet_tracer_mcp.infrastructure.execution.live_bridge")
    bt = pytest.importorskip("packet_tracer_mcp.infrastructure.execution.bridge_token")
    bt.reset_cache()
    his = lb.PTCommandBridge(port=port, token=TOKEN)
    his.start()
    stub = StubPT(port)
    stub.start()
    try:
        s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
        assert s.hosted is None
        assert s.request(echo_js("via-his"), 5) == "via-his"
        s.close()
    finally:
        stub.stop()
        his.stop()
        bt.reset_cache()


def test_packet_tracer_mcps_server_recognises_our_bridge_as_its_own(port, monkeypatch):
    ctx_mod = pytest.importorskip("packet_tracer_mcp.adapters.mcp.bridge_context")
    bt = pytest.importorskip("packet_tracer_mcp.infrastructure.execution.bridge_token")
    bt.reset_cache()
    ours = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    ours.start()
    try:
        ctx = ctx_mod.BridgeContext(port=port)
        assert ctx.bridge_identity() == "ours"
        ours._last_poll = time.time()
        assert ctx.bridge_pt_connected() is True
    finally:
        ours.stop()
        bt.reset_cache()
