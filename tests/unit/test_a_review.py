"""Package A, review fixes (2026-12-01): long waits, Windows bind, host race, handler
timeout, token file mode and race, ledger keys, unauth counting, /ping before the token,
re-host token, and node-executed misdelivery. Offline: random ports, a test token."""

from __future__ import annotations

import errno
import http.server
import json
import os
import socket
import stat
import threading
import time
import urllib.parse

import pytest

from ciscopktrewind.transports import TransportError, bridge_host, pt_bridge
from ciscopktrewind.transports.bridge_host import BridgeHost, _bind_exclusive
from ciscopktrewind.transports.guard import MisdeliveredReply, envelope, guarded, open_envelope
from ciscopktrewind.transports.pt_bridge import NoReply, seal
from test_a_support import (NODE_START_S, OTHER_TOKEN, TOKEN, NodeExtension, StubPT, echo_js, envelope_reply, free_port,
                            http_get, http_post, isolate_token, needs_node, run_node, wait_until)

T = urllib.parse.quote(TOKEN, safe="")


@pytest.fixture(autouse=True)
def _token(monkeypatch, tmp_path):
    yield from isolate_token(monkeypatch, tmp_path)


@pytest.fixture
def port():
    return free_port()


# ---------------------------------------------------- 1. calls longer than 60 s

def test_long_calls_recollect_the_same_rid_past_the_bridge_cap(port, monkeypatch):
    # Scaled down: the bridge caps a wait at 0.5 s (60 s in real life) and we ask in
    # 0.4 s pieces (55 s); the reply comes at 1.5 s, within the caller's 4 s.
    monkeypatch.setattr(bridge_host, "MAX_RESULT_WAIT_SECONDS", 0.5)
    monkeypatch.setattr(pt_bridge, "RESULT_PIECE_S", 0.4)
    stub = StubPT(port, behave=lambda rid, p: [(rid, envelope_reply(rid, p), 1.5)])
    stub.start()
    s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
    s.hosted._longpoll = 0.2
    gets = []
    real_get = pt_bridge._get
    monkeypatch.setattr(pt_bridge, "_get", lambda url, timeout: (gets.append(url), real_get(url, timeout))[1])
    try:
        assert s.request(echo_js("slow"), 4) == "slow"
        assert s(echo_js("slow2"), 4) == "slow2"
        results = [u for u in gets if "/result?" in u]
        assert len(results) >= 6                                    # several pieces...
        assert len({u.split("rid=")[1].split("&")[0] for u in results}) == 2   # ...of the same rids
        assert stub.seen == ["slow", "slow2"]                       # never re-sent
    finally:
        stub.stop()
        s.close()


@pytest.mark.skipif(not os.environ.get("CRW_SLOW_TESTS"), reason="real-time 70 s test: set CRW_SLOW_TESTS=1")
def test_a_reply_at_70_seconds_arrives_within_a_75_second_timeout(port):
    stub = StubPT(port, behave=lambda rid, p: [(rid, envelope_reply(rid, p), 70.0)])
    stub.start()
    s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
    try:
        t0 = time.monotonic()
        assert s.request(echo_js("seventy"), 75) == "seventy"
        assert 69 < time.monotonic() - t0 < 75
        assert stub.seen == ["seventy"]
    finally:
        stub.stop()
        s.close()


def test_await_does_not_spin_on_a_bridge_that_answers_204_at_once(monkeypatch):
    calls = []
    monkeypatch.setattr(pt_bridge, "_get", lambda url, timeout: (calls.append(url), (204, ""))[1])
    t0 = time.monotonic()
    assert pt_bridge._await("http://127.0.0.1:1", "t", "r", 1.0) == (204, "")
    assert 0.9 < time.monotonic() - t0 < 2 and len(calls) <= 8


# ---------------------------------------------------- 2. Windows exclusive bind

class FakeSock:
    def __init__(self):
        self.opts, self.closed = [], False

    def setsockopt(self, *a):
        self.opts.append(a)

    def close(self):
        self.closed = True


class FakeServer:
    address_family, socket_type = socket.AF_INET, socket.SOCK_STREAM
    server_address = ("127.0.0.1", 54321)

    def __init__(self):
        self.socket = FakeSock()


def in_use():
    e = OSError(errno.EADDRINUSE, "only one usage of each socket address")
    e.winerror = 10048
    return e


def test_exclusive_bind_used_first():
    srv, binds = FakeServer(), []
    _bind_exclusive(srv, lambda: binds.append(srv.socket), lambda port: pytest.fail("not asked"))
    assert binds == [srv.socket] and srv.socket.opts == [(socket.SOL_SOCKET, bridge_host._SO_EXCLUSIVEADDRUSE, 1)]


def test_exclusive_bind_falls_back_to_plain_when_only_time_wait_remains():
    srv, binds = FakeServer(), []
    first = srv.socket

    def bind():
        binds.append(srv.socket)
        if len(binds) == 1:
            raise in_use()
    _bind_exclusive(srv, bind, lambda port: False)              # nothing listening
    assert first.closed and binds[1] is srv.socket and srv.socket is not first
    srv.socket.close()


def test_exclusive_bind_never_falls_back_when_someone_listens_or_on_other_errors():
    for listening, err in ((True, in_use()), (False, OSError(errno.EACCES, "denied"))):
        srv = FakeServer()

        def bind():
            raise err
        with pytest.raises(OSError):
            _bind_exclusive(srv, bind, lambda port: listening)
        assert not srv.socket.closed


def test_listening_probe(port):
    assert bridge_host._listening(port) is False
    s = socket.socket()
    s.bind(("127.0.0.1", port))
    s.listen(1)
    try:
        assert bridge_host._listening(port) is True
    finally:
        s.close()


def test_a_burst_of_connections_waits_in_the_backlog_instead_of_being_refused():
    # Regression (CI: windows + ubuntu, one of 12 concurrent replies lost): the default
    # backlog of 5 overflowed while the accept loop was busy; Windows refused the extra
    # connections (a reply POST from PT was lost) and Linux stalled them past the 5 s timeout.
    # Here nobody accepts at all, so every connection has to wait in the backlog.
    srv = bridge_host._Server(("127.0.0.1", 0), bridge_host._Handler)      # listening, not serving
    socks = []
    try:
        for _ in range(40):
            c = socket.socket()
            socks.append(c)
            c.settimeout(2.0)
            c.connect(("127.0.0.1", srv.server_address[1]))
    finally:
        for c in socks:
            c.close()
        srv.server_close()


def test_a_transient_refusal_never_stops_our_own_live_bridge(port):
    s = pt_bridge.BridgeSender(port, TOKEN, bridge_host.report_result_js, host_factory=BridgeHost)
    s._rehost()
    live = s.hosted
    try:
        assert live is not None and live.serving
        live.queue("kept")
        s._rehost()                                    # what send() does after a refused POST
        assert s.hosted is live and live.serving and s.rehosts == 1
        assert live.drain_commands() == ["kept"]       # its queue survived
    finally:
        s.close()
    assert not live.serving


# ---------------------------------------------------- 3. racing to host

class RaceLoser:
    """A host whose bind loses to another program that hosts first (with `token`)."""
    winner = None

    def __init__(self, port, token=None, winner_token=TOKEN):
        self.port, self.winner_token = port, winner_token

    def start(self):
        RaceLoser.winner = BridgeHost(port=self.port, token=self.winner_token, longpoll=0.2)
        RaceLoser.winner.start()
        raise OSError(errno.EADDRINUSE, "Address already in use")

    def stop(self):
        pass


def test_connect_joins_the_bridge_that_won_the_race(port, monkeypatch):
    monkeypatch.setattr(bridge_host, "PTCommandBridge", RaceLoser)
    stub = StubPT(port)
    stub.start()
    try:
        s = pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05)
        assert s.hosted is None
        assert s.request(echo_js("joined"), 5) == "joined"
    finally:
        stub.stop()
        RaceLoser.winner.stop()


def test_diagnose_joins_the_bridge_that_won_the_race(port, monkeypatch):
    monkeypatch.setattr(bridge_host, "PTCommandBridge", RaceLoser)
    try:
        assert pt_bridge.diagnose(port=port, wait=0.2) == pt_bridge.DIAG_NOT_OPENED
    finally:
        RaceLoser.winner.stop()


def test_race_won_by_a_bridge_with_another_token_is_not_joined(port, monkeypatch):
    class Foreign(RaceLoser):
        def __init__(self, port, token=None):
            super().__init__(port, token, winner_token=OTHER_TOKEN)
    monkeypatch.setattr(bridge_host, "PTCommandBridge", Foreign)
    try:
        with pytest.raises(TransportError, match="rejected our token"):
            pt_bridge.connect(port=port, wait_for_pt=1, poll=0.05)
    finally:
        RaceLoser.winner.stop()


def test_two_connects_at_once_share_one_bridge(port):
    stub = StubPT(port)
    stub.start()
    out, go = [], threading.Barrier(2)

    def run():
        go.wait()
        out.append(pt_bridge.connect(port=port, wait_for_pt=10, poll=0.05))
    ts = [threading.Thread(target=run) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    try:
        assert len(out) == 2 and sum(s.hosted is not None for s in out) == 1
        assert [s.request(echo_js(f"c{i}"), 5) for i, s in enumerate(out)] == ["c0", "c1"]
    finally:
        stub.stop()
        for s in out:
            s.close()


# ---------------------------------------------------- 4. handler socket timeout

@pytest.fixture
def quick_host(monkeypatch):
    monkeypatch.setattr(bridge_host._Handler, "timeout", 0.5)
    h = BridgeHost(port=0, token=TOKEN, longpoll=0.2)
    h.start()
    yield h
    h.stop()


def closed_within(sock, seconds):
    sock.settimeout(seconds)
    try:
        return sock.recv(100) == b""
    except (TimeoutError, socket.timeout):
        return False
    except ConnectionResetError:
        return True


def test_a_client_that_sends_nothing_is_dropped(quick_host):
    s = socket.create_connection(("127.0.0.1", quick_host.port))
    try:
        assert closed_within(s, 3)
    finally:
        s.close()


def test_a_body_never_sent_is_dropped_and_the_host_keeps_serving(quick_host):
    s = socket.create_connection(("127.0.0.1", quick_host.port))
    s.sendall((f"POST /queue?t={T} HTTP/1.0\r\nHost: 127.0.0.1:{quick_host.port}\r\n"
               "Content-Length: 100\r\n\r\npartial").encode())
    try:
        assert closed_within(s, 3)
    finally:
        s.close()
    assert quick_host._queue.qsize() == 0
    assert http_get(quick_host.port, f"/status?t={T}")[0] == 200


def test_server_side_waits_outlast_the_socket_timeout(quick_host):
    threading.Timer(1.2, http_post, (quick_host.port, f"/result?t={T}&rid=w", "late")).start()
    assert http_get(quick_host.port, f"/result?t={T}&rid=w&wait=3") == (200, "late")
    quick_host.queue("cmd")
    assert http_get(quick_host.port, f"/next?t={T}") == (200, "cmd")


def test_handler_timeout_default_is_10_seconds():
    assert bridge_host._Handler.timeout == bridge_host.HANDLER_TIMEOUT_S == 10.0


# ---------------------------------------------------- 5, 6. token file

@pytest.fixture
def file_token(monkeypatch, tmp_path):
    monkeypatch.delenv(bridge_host.TOKEN_ENV, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    bridge_host.reset_token_cache()
    yield bridge_host.token_path()
    bridge_host.reset_token_cache()


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_loose_token_file_and_folder_modes_are_tightened(file_token):
    file_token.parent.mkdir(parents=True)
    os.chmod(file_token.parent, 0o755)
    file_token.write_text("Q" * 40, encoding="utf-8")
    os.chmod(file_token, 0o644)
    assert bridge_host.get_bridge_token() == "Q" * 40
    assert stat.S_IMODE(file_token.stat().st_mode) == 0o600
    assert stat.S_IMODE(file_token.parent.stat().st_mode) == 0o700


def test_a_token_file_being_written_by_another_process_is_waited_for(file_token):
    file_token.parent.mkdir(parents=True)
    file_token.write_text("", encoding="utf-8")                 # created (O_EXCL), not yet written
    theirs = "W" * 43
    threading.Timer(0.4, file_token.write_text, (theirs,), {"encoding": "utf-8"}).start()
    assert bridge_host.get_bridge_token() == theirs
    assert file_token.read_text(encoding="utf-8") == theirs


def test_an_old_invalid_token_file_is_replaced_at_once(file_token):
    file_token.parent.mkdir(parents=True)
    file_token.write_text("junk", encoding="utf-8")
    old = time.time() - 60
    os.utime(file_token, (old, old))
    t0 = time.monotonic()
    tok = bridge_host.get_bridge_token()
    assert tok != "junk" and len(tok) >= 32 and time.monotonic() - t0 < 1


# ---------------------------------------------------- 7. ledger keys (node)

LEDGER_RUNNER = r"""
var sent=[];function post(r,d){sent.push(JSON.parse(d));}
%s
var bodies=%s;
for (var i=0;i<bodies.length;i++){ (new Function(bodies[i]))(); }
console.log(JSON.stringify({sent:sent, runs:(typeof __runs==='undefined'?{}:__runs)}));
"""


def ledger_run(bodies, prelude=""):
    return json.loads(run_node(LEDGER_RUNNER % (prelude, json.dumps(bodies))))


def counting_op(op_id):
    return ("if(typeof __runs==='undefined'){__runs={};}__runs['r'+%s]=(__runs['r'+%s]||0)+1;"
            "reportResult({outcome:'applied'});" % (json.dumps(op_id), json.dumps(op_id)))


def sealed(js, rid):
    return seal("function reportResult(d){post(%s,d)}" % json.dumps(rid), envelope(js, rid))


@needs_node
@pytest.mark.parametrize("op_id", ["__proto__", "constructor", "hasOwnProperty", "toString", "valueOf"])
def test_ledger_handles_ids_that_are_object_builtins(op_id):
    js = guarded(counting_op(op_id), op_id, 10**15)
    out = ledger_run([sealed(js, "a"), sealed(js, "b")])
    first, second = (open_envelope(json.dumps(x), r) for x, r in zip(out["sent"], "ab"))
    assert out["runs"] == {"r" + op_id: 1}
    assert first == {"outcome": "applied", "op_id": op_id}
    assert second == dict(first, duplicate=True)


@needs_node
@pytest.mark.parametrize("junk", ["5", "{order:'x',res:{}}", "{order:[],res:null}", "{order:{length:3},res:{}}",
                                  "{res:{}}", "null"])
def test_a_damaged_ledger_is_reset(junk):
    js = guarded(counting_op("op"), "op", 10**15)
    out = ledger_run([sealed(js, "a"), sealed(js, "b")], prelude="__crwOpLedger=%s;" % junk)
    assert out["runs"] == {"rop": 1}
    assert open_envelope(json.dumps(out["sent"][1]), "b")["duplicate"] is True


# ---------------------------------------------------- 8, 9. unauth bookkeeping

def test_host_and_origin_rejections_are_not_token_rejections():
    h = BridgeHost(port=0, token=TOKEN, longpoll=0.2)
    h.start()
    try:
        import http.client
        for hdrs in ({"Host": "evil.example"}, {"Host": f"127.0.0.1:{h.port}", "Origin": "https://evil.example"}):
            c = http.client.HTTPConnection("127.0.0.1", h.port, timeout=5)
            c.putrequest("GET", "/next?t=wrong", skip_host=True)
            for k, v in hdrs.items():
                c.putheader(k, v)
            c.endheaders()
            assert c.getresponse().status == 401
            c.close()
        st = h.status_dict()
        assert st["unauth_count"] == 0 and st["unauth_recent"] is False
        assert pt_bridge.diagnose(port=h.port) == pt_bridge.DIAG_NOT_OPENED
        assert http_get(h.port, "/next?t=wrong")[0] == 401            # a wrong token does count
        assert h.status_dict()["unauth_recent"] is True
    finally:
        h.stop()


def test_status_dict_is_safe_while_rejections_are_recorded():
    h = BridgeHost(port=0, token=TOKEN)
    stop, errors = threading.Event(), []

    def note():
        i = 0
        while not stop.is_set():
            h._note_unauth(f"/p{i % 16}")
            i += 1

    def read():
        try:
            for _ in range(3000):
                h.status_dict()
        except Exception as e:                       # noqa: BLE001
            errors.append(e)
    ts = [threading.Thread(target=note) for _ in range(3)] + [threading.Thread(target=read)]
    for t in ts:
        t.start()
    ts[-1].join()
    stop.set()
    for t in ts:
        t.join()
    assert errors == []


# ---------------------------------------------------- 10. /ping before the token

class Recorder(http.server.BaseHTTPRequestHandler):
    paths: list = []
    ping = b"{}"

    def do_GET(self):
        Recorder.paths.append(self.path)
        body = Recorder.ping if self.path == "/ping" else b'{"connected": true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.mark.parametrize("ping, match", [
    (b"{}", "port"),
    (b'{"service": "something-else", "id": "x"}', "port"),
    (json.dumps({"service": "pt-mcp-bridge", "proto": 1, "id": "f" * 16}).encode(), "rejected our token"),
])
def test_token_is_never_sent_to_a_port_that_isnt_our_bridge(port, ping, match):
    Recorder.paths, Recorder.ping = [], ping
    srv = http.server.HTTPServer(("127.0.0.1", port), Recorder)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with pytest.raises(TransportError, match=match):
            pt_bridge.connect(port=port, wait_for_pt=0.5, poll=0.05)
        pt_bridge.diagnose(port=port, wait=0.1)
        assert Recorder.paths and all("t=" not in p and TOKEN not in p for p in Recorder.paths)
    finally:
        srv.shutdown()
        srv.server_close()


def test_ping_keeps_its_host_check(port):
    h = BridgeHost(port=port, token=TOKEN)
    h.start()
    try:
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.putrequest("GET", "/ping", skip_host=True)
        c.putheader("Host", "evil.example")
        c.endheaders()
        assert c.getresponse().status == 401
        c.close()
    finally:
        h.stop()


# ---------------------------------------------------- 11. re-host with our token

def test_rehost_passes_our_token_and_wraps_factory_failures(port):
    made = []

    class Factory:
        def __init__(self, port, token=None):
            made.append(token)
            raise bridge_host.BridgeTokenError("PT_MCP_BRIDGE_TOKEN is set but isn't a usable token")
    s = pt_bridge.BridgeSender(port, TOKEN, bridge_host.report_result_js, host_factory=Factory)
    with pytest.raises(TransportError, match="couldn't set up the bridge"):
        s._rehost()
    assert made == [TOKEN]
    assert s("reportResult(1)", 0.2) is None                     # PTTransport sees no reply, not a crash


def test_rehost_hosts_with_the_senders_token_even_if_the_env_changes(port, monkeypatch):
    s = pt_bridge.BridgeSender(port, TOKEN, bridge_host.report_result_js, host_factory=BridgeHost)
    monkeypatch.setenv(bridge_host.TOKEN_ENV, "x")                  # would raise if read
    s._rehost()
    try:
        assert s.hosted is not None and s.hosted.token_id == bridge_host.token_fingerprint(TOKEN)
    finally:
        s.close()


# ---------------------------------------------------- node-executed misdelivery

def node_rig(tmp_path, port, mode):
    ext = NodeExtension(tmp_path, port, mode=mode)
    s = pt_bridge.connect(port=port, wait_for_pt=NODE_START_S, poll=0.05)
    s.hosted._longpoll = 0.2
    return ext, s


OP = ("if(typeof __runs==='undefined'){__runs={};}__runs[%(k)s]=(__runs[%(k)s]||0)+1;"
      "reportResult(%(k)s);")


def op(key):
    return OP % {"k": json.dumps(key)}


def runs(s, timeout=10):
    return json.loads(s("reportResult(JSON.stringify(typeof __runs==='undefined'?{}:__runs));", timeout))


@needs_node
def test_node_crossed_replies_are_dropped_and_nothing_reruns(tmp_path, port):
    ext, s = node_rig(tmp_path, port, "swap")
    try:
        ext.hold()
        a, b = s.send(op("A")), s.send(op("B"))
        ext.release()
        for rid in (a, b):
            with pytest.raises(MisdeliveredReply):
                s.collect(rid, 10)
        assert runs(s) == {"A": 1, "B": 1}
        # the same with guarded mutations through the PTTransport callable
        far = int(time.time() * 1000) + 60_000
        ext.hold()
        out = {}
        mutation = ("if(typeof __runs==='undefined'){__runs={};}__runs[%(k)s]=(__runs[%(k)s]||0)+1;"
                    "reportResult({outcome:'applied',detail:%(k)s});")
        ts = [threading.Thread(target=lambda k=k: out.__setitem__(
              k, s(guarded(mutation % {"k": json.dumps(k)}, "op-" + k, far), 10))) for k in ("C", "D")]
        for t in ts:
            t.start()
        assert wait_until(lambda: s.hosted._queue.qsize() == 2)
        ext.release()
        for t in ts:
            t.join()
        assert out == {"C": None, "D": None}
        assert runs(s) == {"A": 1, "B": 1, "C": 1, "D": 1}
    finally:
        ext.stop()
        s.close()


@needs_node
def test_node_reordered_replies_reach_their_callers(tmp_path, port):
    ext, s = node_rig(tmp_path, port, "reverse")
    try:
        ext.hold()
        rids = {k: s.send(op(k)) for k in "ABCDE"}
        ext.release()
        assert {k: s.collect(r, 10) for k, r in rids.items()} == {k: k for k in "ABCDE"}
        assert runs(s) == {k: 1 for k in "ABCDE"}
    finally:
        ext.stop()
        s.close()


@needs_node
def test_node_duplicate_replies_dont_leak_into_later_calls(tmp_path, port):
    ext, s = node_rig(tmp_path, port, "dup")
    try:
        for k in "ABCD":
            assert s.request(op(k), 10) == k
        assert runs(s) == {k: 1 for k in "ABCD"}
    finally:
        ext.stop()
        s.close()


@needs_node
def test_node_delayed_reply_is_collected_late_not_resent(tmp_path, port):
    ext, s = node_rig(tmp_path, port, "delay")
    try:
        with pytest.raises(NoReply) as e:
            s.request(op("late"), 0.3)
        assert s.collect(e.value.rid, 10) == "late"
        assert runs(s) == {"late": 1}
    finally:
        ext.stop()
        s.close()


# ---------------------------------------------------- no token vs wrong token (2026-12-01)

def _status_no_token(port, origin="pt-sm:", path="/status"):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest("GET", path, skip_host=True)
    c.putheader("Host", f"127.0.0.1:{port}")
    c.putheader("Origin", origin)                    # what PT's webview sent, measured
    c.endheaders()
    status = c.getresponse().status
    c.close()
    return status


def test_a_request_with_no_token_is_counted_apart_from_a_wrong_one(port):
    h = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    h.start()
    try:
        assert _status_no_token(port) == 401
        assert http_get(port, "/status?t=")[0] == 401                   # empty ?t= is no token too
        st = h.status_dict()
        assert st["notoken_recent"] is True and st["notoken_count"] == 2
        assert st["unauth_recent"] is False and st["unauth_count"] == 0
        assert pt_bridge.diagnose(port=port) == pt_bridge.DIAG_NO_KEY
        http_get(port, "/status?t=wrong")                                # now a wrong token as well
        st = h.status_dict()
        assert st["unauth_recent"] is True and st["notoken_count"] == 2
        assert pt_bridge.diagnose(port=port) == pt_bridge.DIAG_NO_KEY    # ordered first
    finally:
        h.stop()


def test_a_wrong_token_alone_still_says_reload_the_token(port):
    h = BridgeHost(port=port, token=TOKEN, longpoll=0.2)
    h.start()
    try:
        http_get(port, "/status?t=wrong")
        assert h.status_dict()["notoken_recent"] is False
        assert pt_bridge.diagnose(port=port) == pt_bridge.DIAG_TOKEN_REJECTED
    finally:
        h.stop()


def test_diagnose_sees_a_tokenless_extension_while_hosting_temporarily(port):
    stub = StubPT(port, token="")                    # polls /next with "?t=" (no key)
    stub.start()
    try:
        assert pt_bridge.diagnose(port=port, wait=5) == pt_bridge.DIAG_NO_KEY
    finally:
        stub.stop()


def test_no_key_message_wording():
    assert pt_bridge.DIAG_NO_KEY == (
        "Packet Tracer's extension didn't finish starting (it isn't sending its key). Look for a dialog in "
        "Packet Tracer and answer it (choose to enable MCP-Control-Center), or quit and reopen Packet Tracer.")
    assert pt_bridge._cause({"notoken_recent": True, "unauth_recent": True}) == pt_bridge.DIAG_NO_KEY
    assert pt_bridge._cause({"connected": True, "notoken_recent": True}) == pt_bridge.DIAG_OK


@pytest.mark.skipif(os.name == "nt", reason="POSIX path")
def test_token_is_never_created_in_the_extensions_appdata_mailbox_folder_on_posix(monkeypatch, tmp_path):
    # The extension's file mailbox uses <home>/AppData/Local/packet-tracer-mcp/bridge even on
    # macOS; our token lives at ~/.local/state (or XDG_STATE_HOME), never there.
    monkeypatch.delenv(bridge_host.TOKEN_ENV, raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData" / "Local"))
    bridge_host.reset_token_cache()
    try:
        bridge_host.get_bridge_token()
        assert bridge_host.token_path() == tmp_path / ".local" / "state" / "packet-tracer-mcp" / "bridge_token"
        assert not (tmp_path / "AppData").exists()
    finally:
        bridge_host.reset_token_cache()
