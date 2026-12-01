"""Package A: our bridge host speaks the extension's protocol (offline, random ports)."""

from __future__ import annotations

import http.client
import json
import os
import socket
import stat
import time
import urllib.parse

import pytest

from ciscopktrewind.transports import bridge_host
from ciscopktrewind.transports.bridge_host import BridgeHost, token_fingerprint
from ciscopktrewind.transports.guard import envelope
from ciscopktrewind.transports.pt_bridge import seal
from test_a_support import (NODE, NODE_START_S, OTHER_TOKEN, TOKEN, NodeExtension, http_get, http_post, isolate_token,
                            needs_node, run_node, wait_until)

T = urllib.parse.quote(TOKEN, safe="")


@pytest.fixture(autouse=True)
def _token(monkeypatch, tmp_path):
    yield from isolate_token(monkeypatch, tmp_path)


@pytest.fixture
def host():
    h = BridgeHost(port=0, token=TOKEN, longpoll=0.2)
    h.start()
    yield h
    h.stop()


def raw(port, method, path, headers, body=b""):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for k, v in headers.items():
        c.putheader(k, v)
    if body:
        c.putheader("Content-Length", str(len(body)))
    c.endheaders()
    if body:
        c.send(body)
    r = c.getresponse()
    out = r.status, r.read().decode()
    c.close()
    return out


def test_binds_loopback_only(host):
    assert host._server.server_address[0] == "127.0.0.1"


def test_ping_is_the_same_identity_document_as_packet_tracer_mcp(host):
    status, text = http_get(host.port, "/ping")
    assert status == 200
    assert json.loads(text) == {"service": "pt-mcp-bridge", "proto": 1, "id": token_fingerprint(TOKEN)}
    assert TOKEN not in text


def test_every_other_endpoint_needs_the_token(host):
    for path in ("/status", "/next", "/result?rid=x"):
        assert http_get(host.port, path)[0] == 401
        assert http_get(host.port, path + ("&" if "?" in path else "?") + "t=wrong")[0] == 401
    assert http_post(host.port, "/queue?t=wrong", "reportResult(1)")[0] == 401
    assert host._queue.qsize() == 0
    st = json.loads(http_get(host.port, f"/status?t={T}")[1])
    assert st["unauth_recent"] is True and st["unauth_count"] >= 4 and st["connected"] is False
    assert TOKEN not in json.dumps(st)


def test_token_header_works_too_and_non_ascii_tokens_are_just_rejected(host):
    assert raw(host.port, "GET", "/status", {"Host": f"127.0.0.1:{host.port}", "X-PT-Token": TOKEN})[0] == 200
    assert http_get(host.port, "/status?t=%C3%B1" + "x" * 40)[0] == 401


@pytest.mark.parametrize("hdrs, ok", [
    ({"Host": "{h}"}, True),
    ({"Host": "localhost:{p}"}, True),
    ({"Host": "evil.example:{p}"}, False),          # DNS rebinding
    ({"Host": "127.0.0.1:1"}, False),
    ({}, False),
    ({"Host": "{h}", "Origin": "https://evil.example"}, False),
    ({"Host": "{h}", "Origin": "http://localhost:8000"}, True),
    ({"Host": "{h}", "Origin": "null"}, True),
    ({"Host": "{h}", "Origin": "this-sm://index.html"}, True),   # PT's webview scheme
])
def test_host_and_origin_checks(host, hdrs, ok):
    h = {k: v.format(h=f"127.0.0.1:{host.port}", p=host.port) for k, v in hdrs.items()}
    status, _ = raw(host.port, "GET", f"/status?t={T}", h)
    assert (status == 200) is ok
    status, _ = raw(host.port, "POST", f"/queue?t={T}", h, b"reportResult(1)")
    assert (status == 200) is ok


def test_queue_next_result_round_trip_and_batching(host):
    for i in range(3):
        assert http_post(host.port, f"/queue?t={T}", f"cmd{i}") == (200, "queued")
    status, text = http_get(host.port, f"/next?t={T}")
    assert status == 200 and text == "cmd0\ncmd1\ncmd2"           # one batch, in order
    assert json.loads(http_get(host.port, f"/status?t={T}")[1])["connected"] is True
    assert http_get(host.port, f"/next?t={T}") == (200, "")       # long poll ends empty
    assert http_post(host.port, f"/result?t={T}&rid=r1", "answer") == (200, "ok")
    assert http_get(host.port, f"/result?t={T}&rid=r2&wait=0") == (204, "")
    assert http_get(host.port, f"/result?t={T}&rid=r1&wait=1") == (200, "answer")
    assert http_get(host.port, f"/result?t={T}&rid=r1&wait=0") == (204, "")   # consumed once
    assert http_post(host.port, f"/result?t={T}", "orphan") == (200, "discarded")


def test_result_waits_for_a_late_reply(host):
    import threading
    threading.Timer(0.3, http_post, (host.port, f"/result?t={T}&rid=late", "x")).start()
    t0 = time.monotonic()
    assert http_get(host.port, f"/result?t={T}&rid=late&wait=5") == (200, "x")
    assert time.monotonic() - t0 < 4


def test_results_expire_after_their_ttl():
    h = BridgeHost(port=0, token=TOKEN, result_ttl=0.2)
    h.start()
    try:
        http_post(h.port, f"/result?t={T}&rid=old", "x")
        time.sleep(0.4)
        http_post(h.port, f"/result?t={T}&rid=new", "y")         # any put purges
        assert http_get(h.port, f"/result?t={T}&rid=old&wait=0")[0] == 204
        assert http_get(h.port, f"/result?t={T}&rid=new&wait=0") == (200, "y")
    finally:
        h.stop()


def test_results_table_is_bounded(host):
    for i in range(bridge_host.MAX_RESULT_ITEMS + 20):
        host.put_result(f"r{i}", "x")
    assert len(host._results) <= bridge_host.MAX_RESULT_ITEMS
    assert host.take_result(f"r{bridge_host.MAX_RESULT_ITEMS + 19}", 0) == "x"


def test_queue_is_bounded():
    h = BridgeHost(port=0, token=TOKEN, max_queue=2)
    h.start()
    try:
        assert http_post(h.port, f"/queue?t={T}", "a")[0] == 200
        assert http_post(h.port, f"/queue?t={T}", "b")[0] == 200
        assert http_post(h.port, f"/queue?t={T}", "c")[0] == 503
    finally:
        h.stop()


def test_oversized_body_is_refused_unread(host):
    s = socket.create_connection(("127.0.0.1", host.port), timeout=5)
    s.sendall((f"POST /queue?t={T} HTTP/1.1\r\nHost: 127.0.0.1:{host.port}\r\n"
               f"Content-Length: {bridge_host.MAX_BODY_BYTES + 1}\r\n\r\n").encode())
    assert b" 413 " in s.recv(200)
    s.close()
    assert host._queue.qsize() == 0


def test_second_host_on_the_same_port_fails(host):
    other = BridgeHost(port=host.port, token=TOKEN)
    with pytest.raises(OSError):
        other.start()


def test_stop_releases_waiters_quickly(host):
    import threading
    got = []
    t = threading.Thread(target=lambda: got.append(host.take_result("never", 30)))
    t.start()
    time.sleep(0.1)
    t0 = time.monotonic()
    host.stop()
    t.join(5)
    assert got == [None] and time.monotonic() - t0 < 3


def test_repr_never_shows_the_token(host):
    assert TOKEN not in repr(host)


# ----------------------------------------------------------------------- token file

@pytest.fixture
def file_token(monkeypatch, tmp_path):
    monkeypatch.delenv(bridge_host.TOKEN_ENV, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    bridge_host.reset_token_cache()
    yield
    bridge_host.reset_token_cache()


def test_token_file_is_created_once_private_and_reused(file_token, tmp_path):
    tok = bridge_host.get_bridge_token()
    path = bridge_host.token_path()
    if os.name == "nt":
        assert path == tmp_path / "local" / "packet-tracer-mcp" / "bridge_token"
    else:
        assert path == tmp_path / "xdg" / "packet-tracer-mcp" / "bridge_token"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text(encoding="utf-8") == tok and len(tok) >= 32 and "\n" not in tok
    bridge_host.reset_token_cache()
    assert bridge_host.get_bridge_token() == tok


def test_token_file_tolerates_bom_and_whitespace_and_replaces_garbage(file_token):
    path = bridge_host.token_path()
    path.parent.mkdir(parents=True)
    good = "Z" * 40
    path.write_text("﻿ " + good + "\r\n", encoding="utf-8")
    assert bridge_host.get_bridge_token() == good
    bridge_host.reset_token_cache()
    path.write_text("short", encoding="utf-8")
    new = bridge_host.get_bridge_token()
    assert new != "short" and path.read_text(encoding="utf-8") == new


def test_env_override_must_be_a_real_token(monkeypatch):
    monkeypatch.setenv(bridge_host.TOKEN_ENV, "x")
    with pytest.raises(bridge_host.BridgeTokenError) as e:
        bridge_host.get_bridge_token()
    assert "x" not in str(e.value).split(":")[-1]
    monkeypatch.setenv(bridge_host.TOKEN_ENV, OTHER_TOKEN)
    assert bridge_host.get_bridge_token() == OTHER_TOKEN


def test_token_path_and_fingerprint_match_packet_tracer_mcp(file_token):
    his = pytest.importorskip("packet_tracer_mcp.infrastructure.execution.bridge_token")
    assert his.token_path() == bridge_host.token_path()
    assert his.token_fingerprint(TOKEN) == bridge_host.token_fingerprint(TOKEN)


def test_token_path_is_one_the_extension_searches(file_token, monkeypatch, tmp_path):
    # main.js mcpTokenCandidates(): <home>/AppData/Local/..., <home>/.local/state/..., <home>/.packet-tracer-mcp/...
    monkeypatch.delenv("XDG_STATE_HOME")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData" / "Local"))
    rel = bridge_host.token_path().relative_to(tmp_path).as_posix()
    assert rel in ("AppData/Local/packet-tracer-mcp/bridge_token", ".local/state/packet-tracer-mcp/bridge_token")


# ------------------------------------------------------- the node fake extension

@needs_node
def test_node_extension_runs_a_batch_and_each_reply_finds_its_rid(host, tmp_path):
    ext = NodeExtension(tmp_path, host.port)
    try:
        assert wait_until(lambda: host.polls > 0, NODE_START_S)
        rids = [f"ciscopktrewind-{i:032x}" for i in range(5)]
        from ciscopktrewind.transports.bridge_host import report_result_js
        for r in rids:      # queued together: the extension gets them in one /next
            host.queue(seal(report_result_js(host.port, TOKEN, r), envelope("reportResult(%s);" % json.dumps(r), r)))
        for r in rids:
            reply = host.take_result(r, 10)
            assert reply is not None and json.loads(reply) == {"rid": r, "ok": True, "data": r}
    finally:
        ext.stop()


@needs_node
def test_node_extension_with_a_wrong_token_is_rejected_and_noticed(host, tmp_path):
    ext = NodeExtension(tmp_path, host.port, token=OTHER_TOKEN)
    try:
        assert wait_until(lambda: host.status_dict()["unauth_recent"], NODE_START_S)
        assert host.polls == 0 and not host.is_connected
    finally:
        ext.stop()


def test_node_is_available_for_the_js_tests_or_they_are_skipped():
    if NODE:
        assert run_node("console.log(typeof fetch)") == "function"
