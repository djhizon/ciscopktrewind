"""The bridge connector, with his modules and HTTP replaced by fakes (no PT needed)."""

import builtins
import json
import types

import pytest

from ciscopktrewind.transports import TransportError
from ciscopktrewind.transports import pt_bridge

TOKEN = "tok_" + "x" * 40


class FakeBridge:
    started = stopped = 0

    def __init__(self, port):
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
        return replies.pop(0) if replies else (200, json.dumps({"connected": True}))

    def fake_post(url, body, timeout):
        posts.append((url, body))
        return post_status

    monkeypatch.setattr(pt_bridge, "_get", fake_get)
    monkeypatch.setattr(pt_bridge, "_post", fake_post)
    return gets, posts


def test_missing_extra_gives_an_install_hint(monkeypatch):
    real_import = builtins.__import__

    def no_ptmcp(name, *a, **k):
        if name.startswith("packet_tracer_mcp"):
            raise ImportError(name)
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_ptmcp)
    with pytest.raises(TransportError, match=r"ciscopktrewind\[pt\]"):
        pt_bridge._load()


def test_uses_an_existing_bridge_without_hosting_one(his_modules, monkeypatch):
    http(monkeypatch, [(200, "{}"), (200, json.dumps({"connected": True}))])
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
    http(monkeypatch, [(200, "{}"), (401, "")])
    with pytest.raises(TransportError, match="rejected our token"):
        pt_bridge.connect(poll=0)


def test_sender_correlates_each_call_and_never_shows_the_token(his_modules, monkeypatch):
    gets, posts = http(monkeypatch, [(200, "{}"), (200, json.dumps({"connected": True})),
                                     (200, '"one"'), (200, '"two"')])
    s = pt_bridge.connect(poll=0)
    assert s("reportResult('x')", 5) == '"one"'
    assert s("reportResult('y')", 5) == '"two"'
    rids = [b.split("/*rr ")[1].split("*/")[0] for _, b in posts]
    assert len(set(rids)) == 2                          # unique per call
    assert all(f"rid={r}" in g for r, g in zip(rids, gets[-2:]))
    assert TOKEN not in repr(s)


def test_sender_returns_none_on_timeout(his_modules, monkeypatch):
    http(monkeypatch, [(200, "{}"), (200, json.dumps({"connected": True})), (204, "")])
    assert pt_bridge.connect(poll=0)("reportResult(1)", 1) is None
