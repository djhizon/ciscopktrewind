"""Package J (0.3): the stdio MCP server, driven through main() with StringIO and a fake api."""

import io
import json
import types

import pytest

from ciscopktrewind import __version__, codes, mcp_server
from ciscopktrewind.api import Result


# --- a fake api -----------------------------------------------------------------------------

class FakeApi:
    """Records calls; undo/rewind return a plan until confirmed or given its plan_id."""

    Result = Result

    def __init__(self):
        self.calls = []
        self.applied = []

    def status(self):
        self.calls.append(("status",))
        return Result(codes.OK, {"connected": True, "devices": 3}, ("Connected to Packet Tracer.", "3 devices."))

    def history(self, device=None, limit=20):
        self.calls.append(("history", device, limit))
        items = [{"n": i, "device": "R1", "what": f"interface Gi0/{i} ip address 10.0.{i}.1 255.255.255.0 changed by typing"} for i in range(limit, 0, -1)]
        return Result(codes.OK, {"changes": items},
                      tuple(f"#{i}  18:{i % 60:02d}  R1  interface Gi0/{i} ip address 10.0.{i}.1" for i in
                            range(limit, 0, -1)))

    def log(self, device=None, limit=40, output=False, include_earlier=False):
        self.calls.append(("log", device, limit))
        return Result(codes.NOTHING, {"lines": []}, ("Nothing typed yet.",))

    def undo(self, target=None, confirm=False, plan_id=None, agent=False):
        self.calls.append(("undo", target, confirm, plan_id, agent))
        if plan_id == "p-7f3a":
            self.applied.append(plan_id)
            return Result(codes.OK, {"undone": 12, "device": "R1", "checked": True},
                          ("Undid #12 on R1 (ip address). Checked.",))
        if plan_id:
            return Result(codes.REFUSED, {"reason": "stale_plan"}, ("That plan is out of date. Ask again.",))
        steps = [f"interface Gi0/{i}" for i in range(40)]
        return Result(codes.NEEDS_CONFIRM,
                      {"plan_id": "p-7f3a", "change": 12, "device": "R1", "steps": steps},
                      ("Undo #12 on R1: ip address 10.0.0.1 255.255.255.0 on Gi0/0.",
                       *("  " + s for s in steps),
                       "Plan p-7f3a. Re-run with --yes to apply."))

    def redo(self, confirm=False, plan_id=None):
        self.calls.append(("redo", confirm, plan_id))
        return Result(codes.NOTHING, {}, ("Nothing to redo.",))

    def rewind(self, when=None, confirm=False, plan_id=None):
        self.calls.append(("rewind", when, confirm, plan_id))
        return Result(codes.UNREACHABLE, {"reason": "pt_not_running"}, ("Packet Tracer isn't running.",))

    def save(self, name=None):
        self.calls.append(("save", name))
        return Result(codes.OK, {"name": name}, (f"Saved {name}.",))


@pytest.fixture
def fake(monkeypatch):
    f = FakeApi()
    monkeypatch.setattr(mcp_server, "api", f)
    return f


def run(*messages, raw=None):
    """Feed messages (dicts, or raw strings) through main(); return the parsed replies."""
    lines = [m if isinstance(m, str) else json.dumps(m) for m in messages]
    stdin = io.StringIO("".join(line + "\n" for line in lines))
    stdout = io.StringIO()
    assert mcp_server.main(stdin=stdin, stdout=stdout) == 0
    out = stdout.getvalue()
    assert out == "" or out.endswith("\n")
    parsed = [json.loads(line) for line in out.splitlines()]      # every stdout line is JSON
    return (parsed, out) if raw else parsed


def req(rid, method, params=None):
    m = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        m["params"] = params
    return m


INIT = req(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                             "clientInfo": {"name": "test", "version": "1"}})
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}


def call(rid, name, arguments=None):
    params = {"name": name}
    if arguments is not None:
        params["arguments"] = arguments
    return req(rid, "tools/call", params)


# --- transcript -----------------------------------------------------------------------------

def test_full_session_transcript(fake):
    replies = run(INIT, INITIALIZED, req(2, "tools/list"), call(3, "undo", {}),
                  call(4, "undo", {"plan_id": "p-7f3a"}))
    assert len(replies) == 4                                       # the notification gets no reply

    assert replies[0] == {"jsonrpc": "2.0", "id": 1, "result": {
        "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
        "serverInfo": {"name": "ciscopktrewind", "version": __version__},
        "instructions": mcp_server.INSTRUCTIONS}}

    tools = replies[1]["result"]["tools"]
    assert replies[1]["id"] == 2 and replies[1]["jsonrpc"] == "2.0"
    assert [t["name"] for t in tools] == ["status", "history", "undo", "redo", "rewind", "save", "log"]
    for t in tools:
        assert set(t) <= {"name", "description", "inputSchema", "annotations"}
        assert t["inputSchema"]["type"] == "object"
    assert len(json.dumps(tools)) < 3000                           # token-economical

    plan = replies[2]
    assert plan["id"] == 3 and set(plan) == {"jsonrpc", "id", "result"}
    res = plan["result"]
    assert set(res) == {"content", "structuredContent", "isError"}
    assert res["isError"] is True                                  # code 6 is not 0 or 3
    assert res["structuredContent"]["plan_id"] == "p-7f3a"
    assert res["structuredContent"]["code"] == codes.NEEDS_CONFIRM
    assert res["content"][0]["type"] == "text" and len(res["content"]) == 1
    text = res["content"][0]["text"]
    assert len(text.encode()) <= 200
    assert "p-7f3a" in text and "Undo #12 on R1" in text and "more)" in text
    assert text.endswith("\nTo apply: call undo with target 12 and plan_id p-7f3a.") and "--yes" not in text

    applied = replies[3]
    assert applied == {"jsonrpc": "2.0", "id": 4, "result": {
        "content": [{"type": "text", "text": "Undid #12 on R1 (ip address). Checked."}],
        "structuredContent": {"undone": 12, "device": "R1", "checked": True, "code": 0},
        "isError": False}}
    assert fake.applied == ["p-7f3a"]
    assert fake.calls == [("undo", None, False, None, True), ("undo", None, False, "p-7f3a", True)]


def test_protocol_version_negotiation(fake):
    for asked, answered in [("2025-03-26", "2025-03-26"), ("2024-11-05", "2024-11-05"),
                            ("2099-01-01", mcp_server.LATEST), ("1.0", mcp_server.LATEST)]:
        r = run(req(1, "initialize", {"protocolVersion": asked, "capabilities": {}}))
        assert r[0]["result"]["protocolVersion"] == answered


def test_ping_and_unknown_notifications(fake):
    r = run(INIT, {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}},
            {"jsonrpc": "2.0", "method": "whatever/else"}, req("abc", "ping"))
    assert r[1] == {"jsonrpc": "2.0", "id": "abc", "result": {}}
    assert len(r) == 2


# --- errors ---------------------------------------------------------------------------------

def test_error_codes(fake):
    r = run("{not json", req(2, "no/such"), req(3, "tools/call", {"name": "nope"}),
            call(4, "undo", {"bogus": 1}), call(5, "history", {"limit": "ten"}),
            call(6, "history", {"limit": 0}), call(7, "undo", {"confirm": "yes"}),
            req(8, "tools/call", {}), req(9, "initialize", {}), '"just a string"',
            {"id": 10, "method": "ping"}, call(11, "save", {"name": "x" * 65}))
    assert r[0] == {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
    assert r[1]["id"] == 2 and r[1]["error"]["code"] == -32601
    for reply, rid in zip(r[2:9], range(3, 10)):
        assert reply["id"] == rid and reply["error"]["code"] == -32602, reply
    assert r[9]["error"]["code"] == -32600 and r[9]["id"] is None
    assert r[10]["error"]["code"] == -32600 and r[10]["id"] == 10   # missing "jsonrpc": "2.0"
    assert r[11]["error"]["code"] == -32602
    assert fake.calls == []                                         # bad params never reach the api


def test_batches_follow_the_negotiated_version(fake):
    batch = json.dumps([req(2, "ping"), INITIALIZED, req(3, "ping")])
    old = run(req(1, "initialize", {"protocolVersion": "2025-03-26"}), batch, "[]")
    assert old[1] == [{"jsonrpc": "2.0", "id": 2, "result": {}}, {"jsonrpc": "2.0", "id": 3, "result": {}}]
    assert old[2]["error"]["code"] == -32600
    new = run(INIT, batch)
    assert new[1]["error"]["code"] == -32600


def test_blank_lines_and_eof(fake):
    assert run("", "   ") == []
    assert mcp_server.main(stdin=io.StringIO(""), stdout=io.StringIO()) == 0


# --- isError mapping and tool failures ------------------------------------------------------

@pytest.mark.parametrize("code,is_error", [(codes.OK, False), (codes.NOTHING, False), (codes.FAILED, True),
                                           (codes.UNREACHABLE, True), (codes.REFUSED, True),
                                           (codes.NEEDS_CONFIRM, True), (codes.BUSY, True)])
def test_is_error_mapping(monkeypatch, code, is_error):
    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(status=lambda: Result(code, {}, ("x",))))
    res = run(call(1, "status"))[0]["result"]
    assert res["isError"] is is_error and res["structuredContent"] == {"code": code}


def test_tool_exception_does_not_kill_the_server(monkeypatch, capsys):
    def boom():
        raise RuntimeError("bridge went away")

    def nope(**kw):
        raise NotImplementedError

    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(status=boom, save=nope))
    r = run(call(1, "status"), call(2, "save", {}), req(3, "ping"))
    assert r[0]["result"]["isError"] is True
    assert r[0]["result"]["content"][0]["text"] == "status failed: RuntimeError: bridge went away"
    assert r[1]["result"]["isError"] is True and "not available" in r[1]["result"]["content"][0]["text"]
    assert r[2]["result"] == {}
    assert "bridge went away" in capsys.readouterr().err             # logged to stderr


def test_bad_result_object_is_a_tool_error(monkeypatch):
    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(status=lambda: None))
    res = run(call(1, "status"))[0]["result"]
    assert res["isError"] is True and res["structuredContent"]["code"] == codes.FAILED


# --- argument mapping -----------------------------------------------------------------------

def test_arguments_reach_the_api(fake):
    run(call(1, "undo", {"target": 7, "confirm": True}), call(2, "undo", {"target": "R1"}),
        call(3, "rewind", {"to": "18:14", "confirm": False}), call(4, "rewind", {"to": 3}),
        call(5, "redo", {"plan_id": "p-1"}), call(6, "save", {"name": "before vlans"}),
        call(7, "history", {"device": "S1", "limit": 5}), call(8, "log", {}), call(9, "history"))
    assert fake.calls == [
        ("undo", "7", True, None, True), ("undo", "R1", False, None, True),
        ("rewind", "18:14", False, None), ("rewind", "3", False, None), ("redo", False, "p-1"),
        ("save", "before vlans"), ("history", "S1", 5), ("log", None, 20), ("history", None, 10)]


def test_bare_undo_fails_closed_without_agent_support(monkeypatch):
    calls = []

    def undo(target=None, confirm=False, plan_id=None):           # the 0.3 frozen signature, no `agent`
        calls.append((target, confirm, plan_id))
        return Result(codes.OK, {}, ("done",))

    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(undo=undo))
    r = run(call(1, "undo", {}), call(2, "undo", {"target": 4, "confirm": True}))
    assert r[0]["result"]["isError"] is True and r[0]["result"]["structuredContent"]["code"] == codes.REFUSED
    assert len(r[0]["result"]["content"][0]["text"].encode()) <= 200
    assert calls == [("4", True, None)]                            # a numbered undo still works


# --- budgets --------------------------------------------------------------------------------

def test_undo_reply_budget(fake):
    for args in ({}, {"plan_id": "p-7f3a"}, {"plan_id": "old"}):
        text = run(call(1, "undo", args))[0]["result"]["content"][0]["text"]
        assert len(text.encode()) <= 200


def test_history_is_capped_with_more_marker(fake):
    res = run(call(1, "history", {"limit": 100}))[0]["result"]
    text = res["content"][0]["text"]
    assert len(text.encode()) <= mcp_server.TEXT_BUDGET["history"]
    assert text.splitlines()[-1].startswith("(+") and text.endswith(" more)")
    assert text.splitlines()[0].startswith("#100")
    data = res["structuredContent"]
    assert len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()) <= mcp_server.DATA_BUDGET
    assert len(data["changes"]) + data["changes_more"] == 100


def test_every_reply_is_capped(monkeypatch):
    huge = "é" * 50_000
    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(
        status=lambda: Result(codes.OK, {"blob": huge, "nested": {"x": huge}}, (huge, huge))))
    out = run(call(1, "status"), raw=True)[1]
    assert len(out.encode()) < mcp_server.DATA_BUDGET + 2000
    res = json.loads(out)["result"]
    assert res["structuredContent"]["truncated"] is True
    assert len(res["content"][0]["text"].encode()) <= mcp_server.TEXT_BUDGET["status"]


def test_fit_lines_keeps_tail_and_counts():
    text = mcp_server._fit_lines([f"line {i}" for i in range(50)], 60, ["To apply: plan p-1"])
    assert len(text.encode()) <= 60
    assert text.endswith("To apply: plan p-1") and "more)" in text
    assert mcp_server._fit_lines(["a", "b"], 100) == "a\nb"
    assert len(mcp_server._fit_lines(["x" * 500], 50).encode()) <= 50


# --- secrets and stdout hygiene -------------------------------------------------------------

def test_secrets_are_scanned_out(monkeypatch):
    leaky = Result(codes.OK, {"diff": ["enable secret hunter2", " password 0 swordfish"],
                              "note": "username bob password letmein"},
                   ("Undid #3 on R1:", "enable secret hunter2", " password swordfish", "username bob secret 0 s3cr3t"))
    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(status=lambda: leaky))
    out = run(call(1, "status"), raw=True)[1]
    for secret in ("hunter2", "swordfish", "letmein", "s3cr3t"):
        assert secret not in out
    assert "<redacted>" in out and "Undid #3 on R1:" in out


def test_already_redacted_text_is_left_alone(monkeypatch):
    clean = Result(codes.OK, {}, ("enable secret <redacted>", "Undo #3 on R1: ip address"))
    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(status=lambda: clean))
    text = run(call(1, "status"))[0]["result"]["content"][0]["text"]
    assert text == "enable secret <redacted>\nUndo #3 on R1: ip address"


def test_exception_messages_are_scanned(monkeypatch):
    def boom():
        raise RuntimeError("enable secret hunter2")

    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(status=boom))
    out = run(call(1, "status"), raw=True)[1]
    assert "hunter2" not in out


def test_api_prints_never_reach_stdout(monkeypatch, capsys):
    def chatty():
        print("progress: reading R1")
        return Result(codes.OK, {}, ("ok",))

    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(status=chatty))
    replies, out = run(INIT, call(2, "status"), raw=True)
    assert "progress" not in out and len(replies) == 2
    assert "progress: reading R1" in capsys.readouterr().err


def test_non_ascii_round_trips(monkeypatch):
    monkeypatch.setattr(mcp_server, "api", types.SimpleNamespace(
        save=lambda name=None: Result(codes.OK, {"name": name}, (f"Saved {name}.",))))
    res = run(call(1, "save", {"name": "vor VLANs ü"}))[0]["result"]
    assert res["content"][0]["text"] == "Saved vor VLANs ü."


def test_stray_client_responses_are_ignored(fake):
    r = run({"jsonrpc": "2.0", "id": 5, "result": {}}, {"jsonrpc": "2.0", "id": 6, "error": {"code": 1}},
            {"jsonrpc": "2.0", "id": 7})
    assert len(r) == 1 and r[0]["id"] == 7 and r[0]["error"]["code"] == -32600
