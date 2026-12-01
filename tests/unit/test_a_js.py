"""Package A: the JS we send. Structure, batch hoisting, envelopes, the op guard and the
report function's escaping, run in node where the behaviour matters (skipped without node)."""

from __future__ import annotations

import json

import pytest

from ciscopktrewind.transports import TransportError
from ciscopktrewind.transports.bridge_host import report_result_js
from ciscopktrewind.transports.guard import MisdeliveredReply, envelope, guarded, open_envelope
from ciscopktrewind.transports.pt_bridge import seal
from test_a_support import needs_node, run_node

RIDS = [f"ciscopktrewind-{i:032x}" for i in range(1, 5)]


def wrapped(js, rid, report=None):
    report = report or ("function reportResult(d){post(%s,d)}" % json.dumps(rid))
    return seal(report, envelope(js, rid))


# ------------------------------------------------------------------ structural

def top_level(src: str) -> str:
    """`src` with everything nested inside (), [], {} and strings/comments removed."""
    out, depth, i, n = [], 0, 0, len(src)
    while i < n:
        c = src[i]
        if c in "'\"":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            i = j + 1
            continue
        if src.startswith("//", i):
            i = src.find("\n", i) if "\n" in src[i:] else n
            continue
        if src.startswith("/*", i):
            i = src.index("*/", i) + 2
            continue
        if c in "([{":
            if depth == 0:
                out.append(c)
            depth += 1
        elif c in ")]}":
            depth -= 1
            assert depth >= 0, "unbalanced"
            if depth == 0:
                out.append(c)
        elif depth == 0:
            out.append(c)
        i += 1
    assert depth == 0, "unbalanced"
    return "".join(out)


@pytest.mark.parametrize("body", [
    wrapped("reportResult(1);", RIDS[0]),
    wrapped("function helper(){return 2;} var v=helper(); reportResult(v); // trailing comment", RIDS[0]),
    wrapped(guarded("reportResult({outcome:'applied'});", "op1", 10**13), RIDS[0]),
    seal(report_result_js(54321, "t" * 40, RIDS[0]), envelope("reportResult('x');", RIDS[0])),
    seal(report_result_js(54321, "t" * 40, RIDS[0]),
         envelope(guarded("function f(){} reportResult({});", "op2", 1), RIDS[0])),
])
def test_no_top_level_function_declaration_in_a_wrapped_request(body):
    # One expression statement: (function(){...})(); nothing hoists into the batch.
    assert top_level(body) == "()();"
    assert body.startswith("(function(){var reportResult=")


# ---------------------------------------------------------- real hoisting (node)

@needs_node
def test_batched_requests_each_report_under_their_own_rid():
    # As the bridge does: requests joined by "\n", run as ONE script with new Function.
    # An unsealed request in the middle (old style, hoisted global reportResult) can't
    # capture ours.
    parts = [wrapped("var d=%s;function helper(){return d;}reportResult(helper());" % json.dumps(f"reply-{r}"), r)
             for r in RIDS[:3]]
    parts.insert(1, "function reportResult(d){post('UNSEALED',d)}\ntry{reportResult('old')}catch(e){}")
    parts.append(wrapped("var __x=undefined; __x.boom();", RIDS[3]))     # throws: ok=false, still its own rid
    batch = "\n".join(parts)
    script = ("var sent=[];function post(r,d){sent.push([r,d]);}\n"
              "(new Function(%s))();\nconsole.log(JSON.stringify(sent));" % json.dumps(batch))
    sent = json.loads(run_node(script))
    ours = [(r, json.loads(d)) for r, d in sent if r != "UNSEALED"]
    assert [r for r, _ in ours] == RIDS
    for r, doc in ours[:3]:
        assert doc == {"rid": r, "ok": True, "data": f"reply-{r}"}
        assert open_envelope(json.dumps(doc), r) == f"reply-{r}"
    assert ours[3][1]["rid"] == RIDS[3] and ours[3][1]["ok"] is False
    assert ["UNSEALED", "old"] in sent


@needs_node
def test_wrapped_requests_leak_no_globals_except_the_ledger():
    body = wrapped("var a=1;function b(){};reportResult(a);", RIDS[0])
    op = wrapped(guarded("var c=2;reportResult({outcome:'applied'});", "op-x", 10**13), RIDS[1])
    script = ("var post=function(){};var before=Object.keys(globalThis);"
              "(new Function(%s))();"
              "console.log(JSON.stringify(Object.keys(globalThis).filter(function(k){return before.indexOf(k)<0;})));"
              % json.dumps(body + "\n" + op))
    assert json.loads(run_node(script)) == ["__crwOpLedger"]


@needs_node
def test_envelope_reports_once_and_non_string_data_as_json():
    body = wrapped("reportResult({a:[1,'x']});reportResult('second');", RIDS[0])
    undef = wrapped("reportResult();", RIDS[1])
    script = ("var sent=[];function post(r,d){sent.push(d);}(new Function(%s))();"
              "console.log(JSON.stringify(sent));" % json.dumps(body + "\n" + undef))
    sent = json.loads(run_node(script))
    assert len(sent) == 2
    assert open_envelope(sent[0], RIDS[0]) == {"a": [1, "x"]}
    assert open_envelope(sent[1], RIDS[1]) is None


# ------------------------------------------------------------------ open_envelope

def test_open_envelope_rejects_other_rids_and_non_envelopes():
    good = json.dumps({"rid": "r1", "ok": True, "data": "x"})
    assert open_envelope(good, "r1") == "x"
    with pytest.raises(MisdeliveredReply):
        open_envelope(good, "r2")
    for bad in ('"x"', "PT_ERROR: boom", "hello", "{}", '{"rid":"r1"}', '{"rid":1,"ok":true}', "[1]", ""):
        with pytest.raises(MisdeliveredReply):
            open_envelope(bad, "r1")
    with pytest.raises(TransportError, match="no reply"):
        open_envelope(None, "r1")
    with pytest.raises(TransportError, match="boom"):
        open_envelope(json.dumps({"rid": "r1", "ok": False, "error": "TypeError: boom"}), "r1")


def test_misdelivered_reply_never_carries_the_reply_text():
    secret = json.dumps({"rid": "other", "ok": True, "data": "enable secret hunter2"})
    with pytest.raises(MisdeliveredReply) as e:
        open_envelope(secret, "mine")
    assert "hunter2" not in str(e.value)


# ------------------------------------------------------------------ guarded (node)

GUARD_RUNNER = r"""
var sent=[];function post(r,d){sent.push(JSON.parse(d));}
var bodies=%s;
for (var i=0;i<bodies.length;i++){ (new Function(bodies[i]))(); }
console.log(JSON.stringify({sent:sent, runs:(typeof __runs==='undefined'?{}:__runs),
  ledger:(typeof __crwOpLedger==='undefined'?0:__crwOpLedger.order.length)}));
"""

OP = ("if(typeof __runs==='undefined'){__runs={};}__runs[%(id)s]=(__runs[%(id)s]||0)+1;"
      "reportResult(%(res)s);")


def op_js(op_id, res="{outcome:'applied',detail:'ok'}"):
    return OP % {"id": json.dumps(op_id), "res": res}


def run_guarded(bodies):
    return json.loads(run_node(GUARD_RUNNER % json.dumps(bodies)))


FAR = 10**15        # an expiry far in the future (ms)


@needs_node
def test_guarded_runs_once_and_a_duplicate_gets_the_stored_result():
    js = guarded(op_js("op-1"), "op-1", FAR)
    out = run_guarded([wrapped(js, RIDS[0]), wrapped(js, RIDS[1])])   # delivered twice
    first, second = (open_envelope(json.dumps(s), r) for s, r in zip(out["sent"], RIDS))
    assert out["runs"] == {"op-1": 1}
    assert first == {"outcome": "applied", "detail": "ok", "op_id": "op-1"}
    assert second == dict(first, duplicate=True)


@needs_node
def test_guarded_expired_does_nothing():
    out = run_guarded([wrapped(guarded(op_js("op-2"), "op-2", 1000), RIDS[0])])
    assert out["runs"] == {}
    data = open_envelope(json.dumps(out["sent"][0]), RIDS[0])
    assert data["outcome"] == "expired" and data["op_id"] == "op-2"


@needs_node
def test_guarded_accepts_a_json_string_result_and_records_a_throw_as_unknown():
    s = guarded(op_js("op-3", "JSON.stringify({outcome:'partial'})"), "op-3", FAR)
    t = guarded("var o=null; o.x=1;", "op-4", FAR)
    out = run_guarded([wrapped(s, RIDS[0]), wrapped(t, RIDS[1]), wrapped(t, RIDS[2])])
    a, b, c = (open_envelope(json.dumps(x), r) for x, r in zip(out["sent"], RIDS))
    assert a == {"outcome": "partial", "op_id": "op-3"}
    assert b["outcome"] == "unknown" and "TypeError" in b["detail"]
    assert c == dict(b, duplicate=True)                     # not run again


@needs_node
def test_guarded_ledger_keeps_the_last_256():
    bodies = [wrapped(guarded(op_js(f"op-{i}"), f"op-{i}", FAR), f"r{i}") for i in range(300)]
    bodies.append(wrapped(guarded(op_js("op-299"), "op-299", FAR), "again"))   # still remembered
    bodies.append(wrapped(guarded(op_js("op-0"), "op-0", FAR), "evicted"))     # forgotten: runs again
    out = run_guarded(bodies)
    assert out["ledger"] == 256
    assert out["runs"]["op-299"] == 1 and out["runs"]["op-0"] == 2
    assert out["sent"][-2]["data"]["duplicate"] is True


def test_guarded_values_go_through_json():
    js = guarded("reportResult({});", 'x"); alert(1); ("', 123)
    assert json.dumps('x"); alert(1); ("') in js


# ---------------------------------------------- the report function, through a webview

@needs_node
def test_report_function_round_trips_any_reply_through_the_webview():
    # PT's Script Engine has no XMLHttpRequest: reportResult hands code to the webview.
    # Emulate that (evaluateJavaScriptAsync evals the code) and check the posted body.
    tricky = ["plain", "it's", 'say "hi"', "back\\slash", "a\nb\r\nc", "  ", "ñ 漢 🙂",
              "'+alert(1)+'", "\\'", "</script>"]
    token = "tok_" + "A" * 40
    bodies = [seal(report_result_js(54321, token, RIDS[0]), envelope("reportResult(%s);" % json.dumps(t), RIDS[0]))
              for t in tricky]
    script = r"""
var sent=[];
function XHR(){} XHR.prototype.open=function(m,u){this.m=m;this.u=u;};
XHR.prototype.setRequestHeader=function(){}; XHR.prototype.send=function(b){sent.push([this.m,this.u,b]);};
globalThis.window={webview:{evaluateJavaScriptAsync:function(code){(new Function('XMLHttpRequest',code))(XHR);}}};
var bodies=%s; for(var i=0;i<bodies.length;i++){(new Function(bodies[i]))();}
console.log(JSON.stringify(sent));
""" % json.dumps(bodies)
    sent = json.loads(run_node(script))
    assert len(sent) == len(tricky)
    for (method, url, body), t in zip(sent, tricky):
        assert method == "POST"
        assert url == f"http://127.0.0.1:54321/result?t={token}&rid={RIDS[0]}"
        assert open_envelope(body, RIDS[0]) == t


def test_report_function_is_an_expression_with_no_regex_literals():
    fn = report_result_js(54321, "t" * 40, RIDS[0])
    assert fn.startswith("function reportResult(d){") and fn.endswith("}")
    assert "/g" not in fn
