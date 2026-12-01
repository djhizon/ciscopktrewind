"""`ciscopktrewind mcp`: a stdio MCP server over the operation layer (0.3, package J).

Standard library only. JSON-RPC 2.0, one JSON message per line on stdin/stdout (the MCP stdio
transport). stdout carries protocol messages only; logs go to stderr.

Every tool calls one `api` function and returns its Result: the text lines (capped) as text
content, and the Result data as structuredContent. `isError` is set when the code is not OK or
NOTHING. `undo` and `rewind` without `confirm` return a plan and a `plan_id` (code 6); calling
again with that `plan_id` applies exactly that plan.
"""

from __future__ import annotations

import contextlib
import inspect
import json
import sys

from . import __version__, api, codes
from .api import Result
from .redact import REDACTED, find_secrets, redact

SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")   # newest first
LATEST = SUPPORTED_VERSIONS[0]
_BATCH_VERSIONS = ("2025-03-26", "2024-11-05")                    # 2025-06-18 removed batching

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = \
    -32700, -32600, -32601, -32602, -32603

INSTRUCTIONS = ("Undo, redo and rewind changes in a Cisco Packet Tracer lab. undo/redo/rewind first "
                "return a plan and plan_id; call again with the same target (rewind: to; undo: target) plus that plan_id to apply exactly that plan.")

# Text budgets in UTF-8 bytes, per tool. Structured content has its own cap.
TEXT_BUDGET = {"undo": 200, "redo": 200, "save": 200, "rewind": 300, "status": 800,
               "history": 1500, "log": 1500}
DATA_BUDGET = 8000
MAX_LIMIT = 100
_ERROR_TEXT_BUDGET = 200

_TARGET = {"type": ["integer", "string"], "description": "change number or device name"}
_CONFIRM = {"type": "boolean", "description": "apply without asking (else returns a plan)"}
_PLAN = {"type": "string", "description": "apply exactly this plan from a previous reply"}
_DEVICE = {"type": "string", "description": "device name"}
_LIMIT = {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT}
_RO = {"readOnlyHint": True, "openWorldHint": False}


def _schema(props: dict) -> dict:
    return {"type": "object", "properties": props, "additionalProperties": False}


TOOLS = [
    {"name": "status", "description": "Connection, lab and watcher status.",
     "inputSchema": _schema({}), "annotations": _RO},
    {"name": "history", "description": "Recorded changes, newest first.",
     "inputSchema": _schema({"device": _DEVICE, "limit": _LIMIT}), "annotations": _RO},
    {"name": "undo", "description": "Undo one change (default: the latest agent change).",
     "inputSchema": _schema({"target": _TARGET, "confirm": _CONFIRM, "plan_id": _PLAN}),
     "annotations": {"destructiveHint": True, "idempotentHint": False}},
    {"name": "redo", "description": "Redo the last undone change.",
     "inputSchema": _schema({"confirm": _CONFIRM, "plan_id": _PLAN}),
     "annotations": {"destructiveHint": True, "idempotentHint": False}},
    {"name": "rewind", "description": "Rewind the lab to a save point.",
     "inputSchema": _schema({"to": {"type": ["integer", "string"],
                                    "description": "save point number, name or time (HH:MM)"},
                             "confirm": _CONFIRM, "plan_id": _PLAN}),
     "annotations": {"destructiveHint": True, "idempotentHint": False}},
    {"name": "save", "description": "Make a save point.",
     "inputSchema": _schema({"name": {"type": "string", "maxLength": 64}}),
     "annotations": {"destructiveHint": False}},
    {"name": "log", "description": "Typed-command log.",
     "inputSchema": _schema({"device": _DEVICE, "limit": _LIMIT}), "annotations": _RO},
]
_TOOLS = {t["name"]: t for t in TOOLS}


class ParamsError(ValueError):
    """Bad tool arguments: answered with JSON-RPC -32602."""


def _log(msg: str) -> None:
    try:
        print("ciscopktrewind mcp: " + _scrub(msg), file=sys.stderr, flush=True)
    except Exception:
        pass


# --- secrets and budgets --------------------------------------------------------------

def _scrub(text: str) -> str:
    """Defence in depth: hide anything that still looks like a secret (Result data is redacted)."""
    if not isinstance(text, str) or not text:
        return text
    try:
        if find_secrets(text):
            return redact(text)
    except Exception:
        return REDACTED
    return text


def _scrub_data(value):
    if isinstance(value, str):
        return _scrub(value)
    if isinstance(value, dict):
        return {str(k): _scrub_data(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_data(v) for v in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _scrub(str(value))


def _nbytes(s: str) -> int:
    return len(s.encode("utf-8"))


def _cut(s: str, budget: int) -> str:
    """`s` shortened to at most `budget` UTF-8 bytes, ending in "..." when cut."""
    if _nbytes(s) <= budget:
        return s
    out = s.encode("utf-8")[:max(0, budget - 3)].decode("utf-8", "ignore")
    return out + "..."


def _cut_keep_plan(s: str, budget: int) -> str:
    """Like _cut, but a "plan_id ..." ending is kept whole: the text before it is shortened instead."""
    if _nbytes(s) <= budget:
        return s
    i = s.rfind('" and plan_id')               # cut inside a quoted handle, keep its closing quote
    if i <= 0:
        i = s.rfind("plan_id")
    if i <= 0 or _nbytes(s[i:]) + 3 > budget:
        return _cut(s, budget)
    suffix = s[i:]
    head = s[:i].encode("utf-8")[:budget - _nbytes(suffix) - 3].decode("utf-8", "ignore")
    return head + "..." + suffix


def _fit_lines(lines: list[str], budget: int, tail: list[str] = ()) -> str:
    """Join lines within `budget` bytes; `tail` lines are always kept; dropped lines become "(+N more)"."""
    tail = [_cut_keep_plan(t, budget) for t in tail]            # cut only what can't fit at all
    room = budget - sum(_nbytes(t) + 1 for t in tail)
    if room < 11:                                              # no space for even a cut first line
        return "\n".join(tail) if tail else _cut(lines[0], budget) if lines else ""
    kept: list[str] = []
    used = 0
    for i, line in enumerate(lines):
        rest = len(lines) - i - 1
        marker = len(f"\n(+{rest} more)") if rest else 0
        need = _nbytes(line) + (1 if kept else 0)
        if used + need + marker <= room:
            kept.append(line)
            used += need
            continue
        if not kept:                                       # first line alone is too long: cut it
            more = f" (+{rest} more)" if rest else ""
            kept.append(_cut(line, max(8, room - _nbytes(more))) + more)
        else:
            kept.append(f"(+{len(lines) - i} more)")
        break
    return "\n".join(kept + list(tail))


def _cap_data(data: dict, budget: int = DATA_BUDGET) -> dict:
    """Trim the longest top-level lists until the JSON fits; record what went as `<key>_more`."""
    def size(d):
        return _nbytes(json.dumps(d, ensure_ascii=False, separators=(",", ":")))
    if size(data) <= budget:
        return data
    data = dict(data)
    lists = sorted((k for k, v in data.items() if isinstance(v, list)), key=lambda k: -len(data[k]))
    for key in lists:
        items, dropped = list(data[key]), 0
        while items and size(data) > budget:
            items.pop()
            dropped += 1
            data[key] = items
            data[key + "_more"] = dropped
        if size(data) <= budget:
            return data
    if size(data) > budget:                                # still too big: keep only scalars
        data = {k: v for k, v in data.items() if isinstance(v, (str, int, float, bool)) or v is None}
        data = {k: (_cut(v, 200) if isinstance(v, str) else v) for k, v in data.items()}
        data["truncated"] = True
    return data


# --- tools --------------------------------------------------------------------------------

def _check_args(name: str, args) -> dict:
    if args is None:
        return {}
    if not isinstance(args, dict):
        raise ParamsError("arguments must be an object")
    allowed = _TOOLS[name]["inputSchema"]["properties"]
    for key, value in args.items():
        spec = allowed.get(key)
        if spec is None:
            raise ParamsError(f"unknown argument {key!r} for {name}; allowed: {', '.join(allowed) or 'none'}")
        if value is None:
            continue
        types = spec["type"] if isinstance(spec["type"], list) else [spec["type"]]
        ok = any((t == "string" and isinstance(value, str))
                 or (t == "integer" and isinstance(value, int) and not isinstance(value, bool))
                 or (t == "boolean" and isinstance(value, bool)) for t in types)
        if not ok:
            raise ParamsError(f"{key} must be {' or '.join(types)}")
        if isinstance(value, str) and not value.strip():
            raise ParamsError(f"{key} must not be empty")
        if "maxLength" in spec and len(value) > spec["maxLength"]:
            raise ParamsError(f"{key} is longer than {spec['maxLength']} characters")
        if spec.get("type") == "integer" and not 1 <= value <= spec.get("maximum", value):
            raise ParamsError(f"{key} must be between 1 and {spec.get('maximum')}")
    return args


def _text_arg(value) -> str | None:
    return None if value is None else str(value).strip()


def _accepts(fn, param: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return param in params or any(p.kind is p.VAR_KEYWORD for p in params.values())


def _call_api(name: str, args: dict):
    a = api
    if name == "status":
        return a.status()
    if name == "history":
        return a.history(device=_text_arg(args.get("device")), limit=args.get("limit") or 10)
    if name == "log":
        return a.log(device=_text_arg(args.get("device")), limit=args.get("limit") or 20)
    if name == "save":
        return a.save(name=_text_arg(args.get("name")))
    confirm, plan_id = bool(args.get("confirm")), _text_arg(args.get("plan_id"))
    if name == "undo":
        target = _text_arg(args.get("target"))
        if _accepts(a.undo, "agent"):
            return a.undo(target, confirm=confirm, plan_id=plan_id, agent=True)
        if target is None and plan_id is None:
            # Fail closed: without the agent flag a bare undo could revert a student's typed change.
            return Result(codes.REFUSED, {"reason": "agent_undo_unsupported"},
                              ("This version can't tell agent changes from typed ones.",
                               "Pass the change number: undo {target: N} (see history)."))
        return a.undo(target, confirm=confirm, plan_id=plan_id)
    if name == "redo":
        return a.redo(confirm=confirm, plan_id=plan_id)
    if name == "rewind":
        if plan_id and _text_arg(args.get("to")) is None:
            # Without `to`, rewind only lists save points and would look like a successful apply.
            return Result(codes.USAGE, {"reason": "plan_needs_to"},
                          ("A plan_id needs the save point too: call rewind with to and plan_id.",))
        return a.rewind(_text_arg(args.get("to")), confirm=confirm, plan_id=plan_id)
    raise ParamsError(f"unknown tool {name!r}")


def _render(name: str, result) -> dict:
    code = int(getattr(result, "code", codes.FAILED))
    data = getattr(result, "data", None)
    data = dict(data) if isinstance(data, dict) else {}
    lines = [_scrub(str(line)) for line in (getattr(result, "lines", ()) or ())]
    text_lines = [ln for raw in lines for ln in raw.splitlines() or [""]]
    tail = []
    plan_id = data.get("plan_id")
    if code == codes.NEEDS_CONFIRM and plan_id:
        # The plan id must survive truncation, worded for a tool call rather than the CLI's --yes.
        # Name every argument the apply call needs: plan_id alone can't say what it is a plan for.
        extra = ""
        if name == "rewind" and data.get("handle"):
            extra = f"to {json.dumps(str(data['handle']), ensure_ascii=False)} and "
        elif name == "undo" and data.get("change") is not None:
            extra = f"target {data['change']} and "
        tail = [f"To apply: call {name} with {extra}plan_id {plan_id}."]
        text_lines = [ln for ln in text_lines if str(plan_id) not in ln and "--yes" not in ln]
    if not text_lines and not tail:
        text_lines = [codes.NAMES.get(code, str(code))]
    text = _fit_lines(text_lines, TEXT_BUDGET.get(name, 1500), tail)
    data = _scrub_data(data)
    data.setdefault("code", code)
    data = _cap_data(data)
    return {"content": [{"type": "text", "text": text}], "structuredContent": data,
            "isError": code not in (codes.OK, codes.NOTHING)}


def _tool_error(text: str, code: int = codes.FAILED) -> dict:
    return {"content": [{"type": "text", "text": _cut(_scrub(text), _ERROR_TEXT_BUDGET)}],
            "structuredContent": {"code": code}, "isError": True}


def call_tool(name: str, args) -> dict:
    """Run one tool; raises ParamsError for bad input, never for a failure inside the tool."""
    if name not in _TOOLS:
        raise ParamsError(f"unknown tool {name!r}")
    args = _check_args(name, args)
    try:
        with contextlib.redirect_stdout(sys.stderr):        # nothing may reach the protocol stream
            result = _call_api(name, args)
    except ParamsError:
        raise
    except NotImplementedError:
        return _tool_error(f"{name} is not available in this version.")
    except KeyboardInterrupt:
        raise
    except BaseException as e:                              # a tool error never kills the server
        _log(f"{name} failed: {type(e).__name__}: {e}")
        return _tool_error(f"{name} failed: {type(e).__name__}: {e}")
    try:
        return _render(name, result)
    except Exception as e:
        _log(f"{name} reply failed: {type(e).__name__}: {e}")
        return _tool_error(f"{name} finished but its reply couldn't be shown.")


# --- JSON-RPC -------------------------------------------------------------------------------

class Server:
    def __init__(self):
        self.version: str | None = None                     # negotiated protocol version

    def _ok(self, rid, result):
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    @staticmethod
    def _err(rid, code, message, data=None):
        err = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": rid, "error": err}

    def handle_line(self, line: str):
        """One input line -> a reply (dict or list) or None (notification / nothing to say)."""
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            return self._err(None, PARSE_ERROR, "Parse error")
        if isinstance(msg, list):
            if self.version not in _BATCH_VERSIONS and self.version is not None:
                return self._err(None, INVALID_REQUEST, "Batches are not supported in this protocol version")
            if not msg:
                return self._err(None, INVALID_REQUEST, "Invalid Request")
            replies = [r for r in (self.handle(m) for m in msg) if r is not None]
            return replies or None
        return self.handle(msg)

    def handle(self, msg):
        if not isinstance(msg, dict):
            return self._err(None, INVALID_REQUEST, "Invalid Request")
        rid = msg.get("id")
        is_request = "id" in msg
        if is_request and not (rid is None or isinstance(rid, (str, int))) or isinstance(rid, bool):
            return self._err(None, INVALID_REQUEST, "Invalid Request")
        method = msg.get("method")
        if msg.get("jsonrpc") != "2.0" or not isinstance(method, str):
            if "method" not in msg and ("result" in msg or "error" in msg):
                return None                                 # a stray response from the client: ignore
            return self._err(rid if is_request else None, INVALID_REQUEST, "Invalid Request")
        params = msg.get("params")
        if params is not None and not isinstance(params, (dict, list)):
            return self._err(rid, INVALID_PARAMS, "params must be an object") if is_request else None
        if not is_request:
            return None                                     # notifications (initialized, cancelled, ...)
        try:
            result = self.dispatch(method, params if isinstance(params, dict) else {})
        except _MethodNotFound:
            return self._err(rid, METHOD_NOT_FOUND, f"Method not found: {method}")
        except ParamsError as e:
            return self._err(rid, INVALID_PARAMS, f"Invalid params: {_scrub(str(e))}")
        except KeyboardInterrupt:
            raise
        except BaseException as e:
            _log(f"{method} failed: {type(e).__name__}: {e}")
            return self._err(rid, INTERNAL_ERROR, "Internal error")
        return self._ok(rid, result)

    def dispatch(self, method: str, params: dict):
        if method == "initialize":
            asked = params.get("protocolVersion")
            if not isinstance(asked, str):
                raise ParamsError("protocolVersion is required")
            self.version = asked if asked in SUPPORTED_VERSIONS else LATEST
            return {"protocolVersion": self.version, "capabilities": {"tools": {}},
                    "serverInfo": {"name": "ciscopktrewind", "version": __version__},
                    "instructions": INSTRUCTIONS}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str):
                raise ParamsError("name is required")
            return call_tool(name, params.get("arguments"))
        raise _MethodNotFound(method)


class _MethodNotFound(Exception):
    pass


def _utf8(stream, **kw) -> None:
    reconf = getattr(stream, "reconfigure", None)
    if reconf is not None:
        try:
            reconf(encoding="utf-8", errors="replace", **kw)
        except Exception:
            pass


def main(stdin=None, stdout=None) -> int:
    """Serve MCP on stdio until stdin closes. Returns the exit code."""
    if stdin is None:
        stdin = sys.stdin
        _utf8(stdin)
    if stdout is None:
        stdout = sys.stdout
        _utf8(stdout, newline="\n")
    server = Server()
    try:
        while True:
            line = stdin.readline()
            if not line:
                return 0
            if not line.strip():
                continue
            reply = server.handle_line(line)
            if reply is None:
                continue
            stdout.write(json.dumps(reply, ensure_ascii=False, separators=(",", ":")) + "\n")
            stdout.flush()
    except KeyboardInterrupt:
        return 0
    except (BrokenPipeError, OSError) as e:
        _log(f"stdio closed: {type(e).__name__}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
