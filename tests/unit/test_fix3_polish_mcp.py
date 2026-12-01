"""The plan_id line survives truncation even when the save-point label is 64 four-byte characters."""

from ciscopktrewind import codes, mcp_server
from ciscopktrewind.api import Result


def test_plan_id_survives_a_64_emoji_label(monkeypatch):
    label = "\N{GRINNING FACE}" * 64
    plan = Result(codes.NEEDS_CONFIRM, {"plan_id": "P-9z", "handle": label, "to": "x"},
                  ("Rewind the whole lab to " + label + ".",))
    monkeypatch.setattr(mcp_server.api, "rewind", lambda *a, **k: plan)
    res = mcp_server.call_tool("rewind", {"to": label})
    text = res["content"][0]["text"]
    assert "plan_id P-9z" in text
    assert len(text.encode("utf-8")) <= mcp_server.TEXT_BUDGET["rewind"]
    text.encode("utf-8").decode("utf-8")                       # still valid UTF-8


def test_fit_lines_keeps_an_oversized_tail_plan_id():
    tail = ["To apply: call rewind with to \"" + "\N{GRINNING FACE}" * 64 + "\" and plan_id P-1."]
    text = mcp_server._fit_lines(["a line"], 300, tail)
    assert "plan_id P-1" in text and len(text.encode("utf-8")) <= 300


def test_long_handle_that_used_to_fit_keeps_its_whole_apply_line(monkeypatch):
    label = "实" * 64
    plan = Result(codes.NEEDS_CONFIRM, {"plan_id": "P-9z", "handle": label, "to": "x"}, ("Rewind.",))
    monkeypatch.setattr(mcp_server.api, "rewind", lambda *a, **k: plan)
    text = mcp_server.call_tool("rewind", {"to": label})["content"][0]["text"]
    assert f'to "{label}" and plan_id P-9z.' in text
    assert len(text.encode("utf-8")) <= mcp_server.TEXT_BUDGET["rewind"]


def test_cut_handle_keeps_closing_quote_and_plan_id():
    tail = ["To apply: call rewind with to \"" + "实" * 120 + "\" and plan_id P-1."]
    text = mcp_server._fit_lines(["a line"], 300, tail)
    assert text.endswith('..." and plan_id P-1.') and len(text.encode("utf-8")) <= 300
