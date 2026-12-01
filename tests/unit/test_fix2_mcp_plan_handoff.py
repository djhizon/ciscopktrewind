"""The MCP plan_id handoff must carry the target, so following the reply applies exactly the shown plan."""

import json

from ciscopktrewind import codes, mcp_server
from ciscopktrewind.api import Result


def _tail(res):
    return res["content"][0]["text"].splitlines()[-1]


def test_rewind_plan_names_the_save_point(monkeypatch):
    plan = Result(codes.NEEDS_CONFIRM, {"plan_id": "P1", "handle": "18:14", "to": "x"},
                  ("Rewind the whole lab to 10:10.", "ciscopktrewind rewind \"18:14\" --plan P1"))
    monkeypatch.setattr(mcp_server.api, "rewind", lambda *a, **k: plan)
    res = mcp_server.call_tool("rewind", {"to": "18:14"})
    assert _tail(res) == 'To apply: call rewind with to "18:14" and plan_id P1.'


def test_undo_plan_names_the_change(monkeypatch):
    plan = Result(codes.NEEDS_CONFIRM, {"plan_id": "P2", "change": 6}, ("Undo #6.",))
    monkeypatch.setattr(mcp_server.api, "undo", lambda *a, **k: plan)
    res = mcp_server.call_tool("undo", {"target": 6})
    assert _tail(res) == "To apply: call undo with target 6 and plan_id P2."


def test_redo_plan_stays_bare(monkeypatch):
    plan = Result(codes.NEEDS_CONFIRM, {"plan_id": "P3", "undo": 4}, ("Redo.",))
    monkeypatch.setattr(mcp_server.api, "redo", lambda *a, **k: plan)
    assert _tail(mcp_server.call_tool("redo", {})) == "To apply: call redo with plan_id P3."


def test_rewind_plan_id_without_to_is_not_a_fake_success(monkeypatch):
    calls = []
    monkeypatch.setattr(mcp_server.api, "rewind", lambda *a, **k: calls.append(a) or Result(codes.OK, {}, ()))
    res = mcp_server.call_tool("rewind", {"plan_id": "P1"})
    assert res["isError"] is True and res["structuredContent"]["code"] == codes.USAGE
    assert not calls
    assert "to" in json.dumps(res["content"])
