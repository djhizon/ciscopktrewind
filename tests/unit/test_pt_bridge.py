"""The bridge connector, with his modules and HTTP replaced by fakes (no PT needed)."""

import builtins
import hashlib
import json
import types

import pytest

from ciscopktrewind.transports import TransportError
from ciscopktrewind.transports import pt_bridge

TOKEN = "tok_" + "x" * 40
# 0.3: /ping must name the bridge service and our token's fingerprint before we send the token.
PING = (200, json.dumps({"service": "pt-mcp-bridge", "proto": 1,
                         "id": hashlib.sha256(TOKEN.encode()).hexdigest()[:16]}))
FOREIGN_PING = (200, json.dumps({"service": "pt-mcp-bridge", "proto": 1, "id": "0" * 16}))


class FakeBridge:
    started = stopped = 0

    def __init__(self, port, token=None):
        self.port = port

    def start(self):
        FakeBridge.started += 1

    def stop(self):
        FakeBridge.stopped += 1


@pytest.fixture
def his_modules(monkeypatch):
    FakeBridge.started = FakeBridge.stopped = 0
    live = types.SimpleNamespace(DEFAULT_PORT=54321, PTCommandBridge=FakeBridge,
                                 report_result_js=lambda port, token, rid: f"/*rr {rid}*/")
    tok = types.SimpleNamespace(get_bridge_token=lambda: TOKEN)
    monkeypatch.setattr(pt_bridge, "_load", lambda: (live, tok))
    return live


def http(monkeypatch, get_replies, post_status=200):
    gets, posts = [], []
    replies = list(get_replies)

    def fake_get(url, timeout):
        gets.append(url)
        r = replies.pop(0) if replies else (200, json.dumps({"connected": True}))
        return r(url) if callable(r) else r

    def fake_post(url, body, timeout):
        posts.append((url, body))
        return post_status

    monkeypatch.setattr(pt_bridge, "_get", fake_get)
    monkeypatch.setattr(pt_bridge, "_post", fake_post)
    return gets, posts


def test_works_without_packet_tracer_mcp(monkeypatch):
    # 0.3: the connector is built in; the [pt] extra is no longer needed.
    real_import = builtins.__import__

    def no_ptmcp(name, *a, **k):
        if name.startswith("packet_tracer_mcp"):
            raise ImportError(name)
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_ptmcp)
    live, tok = pt_bridge._load()
    assert live.DEFAULT_PORT == 54321 and callable(tok.get_bridge_token)


def test_uses_an_existing_bridge_without_hosting_one(his_modules, monkeypatch):
    http(monkeypatch, [PING, (200, json.dumps({"connected": True}))])
    s = pt_bridge.connect(poll=0)
    assert s.hosted is None and FakeBridge.started == 0


def test_hosts_a_bridge_when_none_is_running(his_modules, monkeypatch):
    http(monkeypatch, [(0, ""), (200, json.dumps({"connected": False})), (200, json.dumps({"connected": True}))])
    s = pt_bridge.connect(poll=0)
    assert s.hosted is not None and FakeBridge.started == 1
    s.close()
    assert FakeBridge.stopped == 1


def test_gives_up_with_a_clear_message_if_pt_never_connects(his_modules, monkeypatch):
    http(monkeypatch, [(0, "")] + [(200, json.dumps({"connected": False}))] * 1000)
    with pytest.raises(TransportError, match="MCP BUILDER"):
        pt_bridge.connect(wait_for_pt=0.05, poll=0.01)
    assert FakeBridge.stopped == 1                      # doesn't leave a bridge running


def test_foreign_bridge_rejecting_our_token(his_modules, monkeypatch):
    http(monkeypatch, [FOREIGN_PING])
    with pytest.raises(TransportError, match="rejected our token"):
        pt_bridge.connect(poll=0)


def test_sender_correlates_each_call_and_never_shows_the_token(his_modules, monkeypatch):
    def reply(data):          # 0.3: replies are envelopes naming the rid they answer
        def make(url):
            rid = url.split("rid=")[1].split("&")[0]
            return 200, json.dumps({"rid": rid, "ok": True, "data": data})
        return make

    gets, posts = http(monkeypatch, [PING, (200, json.dumps({"connected": True})),
                                     reply('"one"'), reply('"two"')])
    s = pt_bridge.connect(poll=0)
    assert s("reportResult('x')", 5) == '"one"'
    assert s("reportResult('y')", 5) == '"two"'
    rids = [b.split("/*rr ")[1].split("*/")[0] for _, b in posts]
    assert len(set(rids)) == 2                          # unique per call
    assert all(f"rid={r}" in g for r, g in zip(rids, gets[-2:]))
    assert TOKEN not in repr(s)


def test_sender_returns_none_on_timeout(his_modules, monkeypatch):
    http(monkeypatch, [PING, (200, json.dumps({"connected": True})), (204, "")])
    assert pt_bridge.connect(poll=0)("reportResult(1)", 1) is None


def test_requests_are_sealed_so_batched_requests_cannot_swap_replies():
    from ciscopktrewind.transports.pt_bridge import seal
    fn = "function reportResult(d){post('RID',d)}"
    body = seal(fn, "var d=1;reportResult(d);")
    assert body.startswith("(function(){var reportResult=function reportResult(d)")
    assert body.endswith("})();")
    assert "try{var d=1;reportResult(d);}catch(__e){reportResult('PT_ERROR: '+__e);}" in body


def test_sealed_requests_keep_their_own_reportresult_in_one_script():
    # Two requests joined in one script, as the bridge does with a batch: each must
    # report under its own rid. Checked with a tiny JS engine if one is available.
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("no JavaScript engine here")
    from ciscopktrewind.transports.pt_bridge import seal
    out = []
    script = "var sent=[];function post(r,d){sent.push(r+'='+d);}\n"
    for rid in ("A", "B"):
        script += seal("function reportResult(d){post('%s',d)}" % rid, "reportResult('%s-reply');" % rid) + "\n"
    script += "console.log(sent.join(','));"
    out = subprocess.run([node, "-e", script], capture_output=True, text=True, encoding="utf-8",
                         timeout=30).stdout.strip()
    assert out == "A=A-reply,B=B-reply"
