"""Safe calls into Packet Tracer (0.3, package A). The rules are in ops.py.

Every request goes through `seal` (pt_bridge.py) and carries a reply envelope so a reply
can't be mistaken for another request's (spike S13b). Mutations also get an expiry and an
op-id ledger inside PT, so a late or duplicate delivery never changes the lab twice.

All JS here is plain ES5 (PT's Script Engine) and every value goes in through json.dumps.
Nothing is declared at the top level: each piece is a function expression called in place,
so requests batched into one script can't see each other.
"""

from __future__ import annotations

import json

from . import TransportError

LEDGER_SIZE = 256
LEDGER_GLOBAL = "__crwOpLedger"          # {order: ["k"+op_id...], res: {"k"+op_id: result}} inside PT


class MisdeliveredReply(Exception):
    """A reply for another request arrived (an unsealed client shared our batch): dropped."""


def _js(value) -> str:
    return json.dumps(value)


def envelope(js: str, rid: str) -> str:
    """JS that runs `js` (which calls reportResult(x) once) and reports
    JSON {"rid": rid, "ok": true, "data": x} instead, or {"rid", "ok": false, "error"}."""
    r = _js(rid)
    return ("(function(__crwPost){var __crwDone=false;"
            "var reportResult=function(x){if(__crwDone){return;}"
            "var s=JSON.stringify({rid:" + r + ",ok:true,data:(x===undefined?null:x)});"
            "__crwDone=true;__crwPost(s);};"
            "try{" + js + "\n}catch(__e){if(!__crwDone){var m='error';try{m=String(__e);}catch(__f){}"
            "__crwDone=true;__crwPost(JSON.stringify({rid:" + r + ",ok:false,error:m}));}}"
            "})(reportResult);")


def open_envelope(reply: str | None, rid: str):
    """The `data` of a reply to `rid`. Raises MisdeliveredReply for another rid or a reply
    that isn't an envelope, TransportError for ok=false or None (no reply)."""
    if reply is None:
        raise TransportError("no reply from Packet Tracer")
    try:
        doc = json.loads(reply)
    except (TypeError, ValueError):
        doc = None
    if not (isinstance(doc, dict) and isinstance(doc.get("rid"), str) and isinstance(doc.get("ok"), bool)):
        raise MisdeliveredReply("a reply that isn't ours arrived; dropped it")
    if doc["rid"] != rid:
        raise MisdeliveredReply("a reply for another request arrived; dropped it")
    if not doc["ok"]:
        err = str(doc.get("error") or "unknown error")
        raise TransportError("Packet Tracer reported an error: " + err[:300])
    return doc.get("data")


def guarded(op_js: str, op_id: str, expires_at_ms: int) -> str:
    """JS for a mutation: if PT's Date.now() > expires_at_ms report "expired" and do nothing;
    if op_id is in the ledger (a JS global map) report its stored result with duplicate=true;
    else run op_js (which checks its own Guard, applies, reads back and reports an OpResult-
    shaped object), store the result under op_id (keep the last 256), and report it."""
    i = _js(str(op_id))
    g = LEDGER_GLOBAL
    unknown = "{op_id:__id,outcome:'unknown',detail:%s}"
    return (
        "(function(){var __id=" + i + ",__exp=" + _js(int(expires_at_ms)) + ";"
        "var __own=Object.prototype.hasOwnProperty,__key='k'+__id;"
        # Reset anything that isn't our ledger shape; results live in a prototype-free
        # map under 'k'+op_id, so an id like "__proto__" is just a key.
        "if(typeof " + g + "!=='object'||!" + g + "||!(" + g + ".order instanceof Array)"
        "||typeof " + g + ".res!=='object'||!" + g + ".res){" + g + "={order:[],res:Object.create(null)};}"
        "var L=" + g + ";"
        "if(__own.call(L.res,__key)){var p=L.res[__key],c=Object.create(null);"
        "for(var k in p){if(__own.call(p,k)){c[k]=p[k];}}c.duplicate=true;reportResult(c);return;}"
        "if(Date.now()>__exp){reportResult({op_id:__id,outcome:'expired',"
        "detail:'Packet Tracer got this too late, so nothing was changed'});return;}"
        "var __got=null,__has=false;"
        "try{(function(reportResult){" + op_js + "\n})(function(x){if(!__has){__has=true;__got=x;}});}"
        "catch(__e){if(!__has){__has=true;__got=" + unknown % "'Packet Tracer raised '+((__e&&__e.name)||'an error')+' while applying it'" + ";}}"
        "if(!__has){__got=" + unknown % "'Packet Tracer gave no result for it'" + ";}"
        "if(typeof __got==='string'){try{__got=JSON.parse(__got);}catch(__p){__got=null;}}"
        "if(!__got||typeof __got!=='object'){__got=" + unknown % "'unreadable result'" + ";}"
        "if(__got.op_id===undefined){__got.op_id=__id;}"
        # The ledger keeps the outcome but never PT's per-command output (it could echo a
        # typed secret and would otherwise persist in PT for the session).
        "var __keep=Object.create(null);for(var __k in __got){if(__own.call(__got,__k)){__keep[__k]=__got[__k];}}"
        "if(__keep.results instanceof Array){var __r=[];for(var __j=0;__j<__keep.results.length;__j++){"
        "var __x=__keep.results[__j];__r.push(__x instanceof Array?[__x[0],'']:__x);}__keep.results=__r;}"
        "L.res[__key]=__keep;L.order.push(__key);"
        "while(L.order.length>" + str(LEDGER_SIZE) + "){delete L.res[L.order.shift()];}"
        "reportResult(__got);})();"
    )
