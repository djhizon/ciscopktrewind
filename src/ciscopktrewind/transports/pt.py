"""Cisco Packet Tracer, through a Script-Engine bridge.

This module never imports packet-tracer-mcp. It takes a `send_and_wait(js, timeout)`
callable (the shape Mats2208's MCP uses): the JS runs inside PT and must call
`reportResult(text)` once; the callable returns that text, or None on timeout.

Measured on PT 9.0.0 (HANDOFF.md): `device.enterCommand(cmd, mode)` doesn't touch
the console line a student types in; mode "global" resets to global config and ""
keeps the current sub-mode; PT doesn't fall back to global from a sub-mode.

0.3 (package E): `PTLab.read_lab` also reads hosts (facts), the topology and, in the
"full" tier, server services; `PTLab.run(op)` makes every change as one guarded call
(transports/guard.py) that is never re-sent. The JS lives in pt_js.py.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Callable

from ..facts import spec_for
from ..model import DeviceIdentity, VlanEntry
from ..ops import Op, OpResult
from ..store import device_key
from . import (CommandResult, ConsoleRead, DeviceState, LabState, TopoDevice, TopoLink, TopoNote, Topology,
               TransportError)
from . import guard
from . import pt_js
from .pt_js import _js, chunk_commands, config_fnv  # noqa: F401  (re-exported for callers)

__all__ = ["DeviceNameError", "PTLab", "PTTransport", "chunk_commands", "config_fnv", "parse_op_reply",
           "topo_key"]

SendAndWait = Callable[[str, float], "str | None"]
_BAD_NAME = re.compile(r"[\x00-\x1f\x7f]")
NAME_MAX = 64            # what a person may type for `pt` commands
LAB_NAME_MAX = 4096      # names that came from the lab itself (PT allows long names; m-row)


class DeviceNameError(TransportError, ValueError):
    """A device name we won't put in a request. A TransportError (callers handle it as
    "can't reach that device") and a ValueError (0.1/0.2 callers and tests)."""


_READ = """
var d = ipc.network().getDevice(%(dev)s);
if (!d) { reportResult(JSON.stringify({found: false})); }
else {
  var run = String(d.enterCommand('show running-config', 'enable').second);
  var vm = null, vlans = null;
  try { vm = d.getProcess('VlanManager'); } catch (e) { vm = null; }
  if (vm) {
    vlans = [];
    for (var i = 0; i < vm.getVlanCount(); i++) {
      var x = vm.getVlanAt(i);
      vlans.push([x.getVlanNumber(), String(x.getName())]);
    }
  }
  reportResult(JSON.stringify({
    found: true, run: run, vlans: vlans,
    model: String(d.getModel()),
    serial: (typeof d.getSerialNumber === 'function') ? String(d.getSerialNumber()) : '',
    hostname: (typeof d.getHostName === 'function') ? String(d.getHostName()) : ''
  }));
}
"""

# Sent through guard.guarded (expiry + op-id ledger). `__wantCfg` (a line put in front of
# the template) is the config hash the device must still have; absent: no config check.
# Stops at the first rejected command: if `interface X` failed, its sub-commands
# would land in the wrong mode.
_APPLY = """
var d = ipc.network().getDevice(%(dev)s);
if (!d) { reportResult(JSON.stringify({found: false})); }
else {
  var L = %(cmds)s, out = [];
  if (typeof __wantCfg === 'string' && __fnv(String(d.enterCommand('show running-config', 'enable').second)) !== __wantCfg) {
    reportResult({found: true, refused: 'stale'});
  } else {
    for (var i = 0; i < L.length; i++) {
      var r = d.enterCommand(L[i][1], L[i][0]);
      out.push([Number(r.first), String(r.second).slice(0, 300)]);
      if (Number(r.first) !== 0) { break; }
    }
    reportResult({found: true, results: out,
                  cfg: __fnv(String(d.enterCommand('show running-config', 'enable').second))});
  }
}
"""


def _decode(raw):
    """A reply as Python data. Accepts the text the 0.2 sender returns, or data a sender
    already decoded; JSON text that holds JSON text (double encoded) is decoded twice."""
    if raw is None:
        raise TransportError("Packet Tracer did not answer (is the bridge connected?)")
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if not isinstance(raw, str):
        return raw
    if raw.startswith(("PT_ERROR", "ERROR")):
        raise TransportError(f"Packet Tracer reported an error: {raw[:200]}")
    try:
        data = json.loads(raw)
        if isinstance(data, str) and data[:1] in ("{", "["):
            data = json.loads(data)
    except ValueError:
        raise TransportError("unreadable reply from Packet Tracer") from None
    return data


def _ask(send, js: str, timeout: float):
    """Send one request. A package-A BridgeSender's `request` (enveloped, rid-checked) is
    used when there is one; otherwise the 0.2 `send_and_wait` callable. Returns raw reply
    data (decode with _decode); None means no reply. A misdelivered reply counts as none."""
    request = getattr(send, "request", None)
    if callable(request):
        try:
            return request(js, timeout)
        except guard.MisdeliveredReply:
            return None
        except TransportError as exc:
            if type(exc).__name__ == "NoReply":
                return None
            raise
    return send(js, timeout)


class PTTransport:
    def __init__(self, device: str, send_and_wait: SendAndWait, timeout: float = 30.0, chunk: int = 150,
                 *, from_lab: bool = False):
        """`from_lab`: the name was read from the lab (PTLab.device), so any length PT allows
        is fine; a name a person typed stays limited to 64 characters."""
        limit = LAB_NAME_MAX if from_lab else NAME_MAX
        if not isinstance(device, str) or not device or len(device) > limit or _BAD_NAME.search(device):
            raise DeviceNameError(f"device name must be 1-{limit} printable characters")
        self.device = device
        self._send = send_and_wait
        self.timeout = timeout
        self.chunk = chunk
        self._cfg: str | None = None     # hash of the running-config this transport last saw

    def _call(self, js: str) -> dict:
        data = _decode(_ask(self._send, js, self.timeout))
        if not isinstance(data, dict) or not data.get("found"):
            raise TransportError(f"no device named {self.device!r} in the open lab")
        return data

    def read_state(self) -> DeviceState:
        d = self._call(_READ % {"dev": _js(self.device)})
        run = d.get("run")
        if not isinstance(run, str) or "hostname" not in run:
            raise TransportError("the device didn't return a running-config")
        vlans = d.get("vlans")
        try:
            table = None if vlans is None else tuple(VlanEntry(int(n), str(name)) for n, name in vlans)
            state = DeviceState(DeviceIdentity(str(d["model"]), str(d["serial"]), str(d["hostname"])), run, table)
            self._cfg = config_fnv(run)
            return state
        except (KeyError, TypeError, ValueError):
            raise TransportError("unreadable reply from Packet Tracer") from None

    def apply(self, commands: list[tuple[str, str]]) -> list[CommandResult]:
        """Types the commands in chunks that only break before a "global" line, so a block
        is never split from its parent (defect 8)."""
        results: list[CommandResult] = []
        for part in chunk_commands([[mode, cmd] for mode, cmd in commands], self.chunk):
            # One guarded call per chunk (ops.py rules): PT skips it if it arrives after
            # the wait, runs a duplicate delivery once, and refuses if the config isn't
            # what we last read (read_state, or the previous chunk's read-back).
            want, self._cfg = self._cfg, None
            pre = "var __wantCfg = %s;\n" % _js(want) if want else ""
            js = guard.guarded(pre + _APPLY % {"dev": _js(self.device), "cmds": _js(part)} + pt_js.LIB,   # LIB: hoisted helpers (__fnv)
                               
                               uuid.uuid4().hex, int(time.time() * 1000 + self.timeout * 1000))
            raw = _ask(self._send, js, self.timeout)
            if raw is None:
                raise TransportError("Packet Tracer did not answer; the commands may or may not have been "
                                     "typed. They are never re-sent: read the device again.")
            d = _decode(raw)
            if isinstance(d, dict) and d.get("outcome") == "expired":
                raise TransportError("Packet Tracer got the commands too late and typed nothing")
            if isinstance(d, dict) and d.get("outcome") == "unknown":
                raise TransportError("Packet Tracer did not confirm the commands; they may or may not "
                                     "have been typed. They are never re-sent: read the device again.")
            if not isinstance(d, dict) or not d.get("found"):
                raise TransportError(f"no device named {self.device!r} in the open lab")
            if d.get("refused") == "stale":
                raise TransportError("the configuration changed since it was read, so nothing was typed")
            cfg = d.get("cfg")
            self._cfg = cfg if isinstance(cfg, str) and cfg else None
            got = d.get("results")
            if not isinstance(got, list) or len(got) > len(part) or \
                    not all(isinstance(x, list) and len(x) == 2 for x in got):
                raise TransportError("unexpected reply while typing commands")
            try:
                results += [CommandResult(part[i][1], int(s), str(o)) for i, (s, o) in enumerate(got)]
            except (TypeError, ValueError):
                raise TransportError("unexpected reply while typing commands") from None
            if len(got) < len(part) or (got and results[-1].status != 0):   # stopped at a rejection
                break
        return results


# Save points (S12): fileSaveToBytes leaves the student's active file alone; fileSaveAs*
# would retarget it. Bytes come back in slices so each reply stays far below the
# bridge's 1 MiB limit (a byte is up to 5 characters of JSON). Each save uses its own
# global (defect 10: two saves at once never share a buffer); the name is ours (uuid hex).
_SAVE_BEGIN = "%(g)s = ipc.appWindow().fileSaveToBytes(); reportResult(JSON.stringify({len: %(g)s.length}));"
_SAVE_PART = ("if (typeof %(g)s === 'undefined' || %(g)s === null) { reportResult(JSON.stringify({missing: true})); }"
              " else { reportResult(JSON.stringify([].slice.call(%(g)s, %(a)d, %(b)d))); }")
_SAVE_END = ("try { %(g)s = null; } catch (e) {} "
             "try { var g = (function () { return this; })(); if (g) { delete g[%(name)s]; } } catch (e) {} "
             "reportResult('1');")
_OPEN = """
var fm = ipc.systemFileManager(), p = %(path)s;
var __cur = ipc.appWindow().getActiveFile();
if (typeof __wantFile === 'string' && (__cur ? String(__cur.getSavedFilename()) : '') !== __wantFile) {
  reportResult(JSON.stringify({ok: false, why: 'another file is active now'})); }
else if (!fm.fileExists(p)) { reportResult(JSON.stringify({ok: false, why: 'missing'})); }
else { var r = ipc.appWindow().fileOpen(p); var f = ipc.appWindow().getActiveFile();
  reportResult(JSON.stringify({ok: String(r) === '0', ret: String(r), file: f ? String(f.getSavedFilename()) : ''})); }
"""
_ACTIVE = "var f = ipc.appWindow().getActiveFile(); reportResult(JSON.stringify(f ? String(f.getSavedFilename()) : ''));"
SLICE = 150_000
_IOS_TYPES = (0, 1, 16)
_OUTCOMES = frozenset({"applied", "partial", "refused-stale", "refused-missing", "expired", "unknown", "failed"})


def topo_key(model: str, serial: str, name: str) -> tuple[str, bool]:
    """(key, weak). store.device_key(model, serial); with no serial, a key from model + name
    (in its own domain, so it never equals a serial key) and weak=True: rewind only."""
    if serial:
        return device_key(DeviceIdentity(model, serial, name)), False
    return hashlib.sha256(f"weak\0{model}\0{name}".encode("utf-8", "surrogatepass")).hexdigest()[:32], True


def _num(x, default=0.0) -> float:
    return float(x) if isinstance(x, (int, float)) and not isinstance(x, bool) else default


def _host_state(h: dict) -> tuple[str, DeviceState, list[str]]:
    name, model, serial = str(h["n"]), str(h.get("m", "")), str(h.get("s", ""))
    raw = h.get("f") or {}
    if not isinstance(raw, dict):
        raise TypeError("facts")
    facts = tuple(sorted((k, pt_js.coerce_fact(k, v)) for k, v in raw.items()
                         if isinstance(k, str) and spec_for(k) is not None))
    unread = tuple(sorted({str(u) for u in (h.get("u") or ())}))
    errors = [f"{name}: {e}" for e in (h.get("e") or ())]
    return name, DeviceState(DeviceIdentity(model, serial, name), "", None, facts, unread), errors


def _topology(d: dict) -> Topology | None:
    if "topo" not in d:
        return None                     # a 0.2-shaped reply
    devices = []
    for name, model, serial, typ, x, y, power in d["topo"]:
        key, weak = topo_key(str(model), str(serial), str(name))
        devices.append(TopoDevice(key, str(name), str(model), str(serial), int(_num(typ, -1)), _num(x), _num(y),
                                  power is True, weak))
    links = []
    for row in d.get("links") or ():
        if len(row) < 9:
            continue
        n1, p1, n2, p2, cable, m1, s1, m2, s2 = row[:9]
        k1, _ = topo_key(str(m1), str(s1), str(n1))
        k2, _ = topo_key(str(m2), str(s2), str(n2))
        (ak, ap), (bk, bp) = sorted(((k1, str(p1)), (k2, str(p2))))
        links.append(TopoLink(ak, ap, bk, bp, str(cable)))
    notes = []
    for row in d.get("notes") or ():
        nid, text, x, y = row
        notes.append(TopoNote(str(nid), str(text), _num(x), _num(y)))
    desc = d.get("desc")
    return Topology(tuple(sorted(devices, key=lambda t: (t.key, t.name))), tuple(sorted(links,
                    key=lambda lk: (lk.a_key, lk.a_port, lk.b_key, lk.b_port, lk.cable))),
                    tuple(sorted(notes, key=lambda n: n.id)), None if desc is None else str(desc))


_IOS_DETAIL = re.compile(
    r"(|line \d+ of \d+ was rejected \(status -?\d+\)|no device with that name in the lab"
    r"|a different device has that name now|the configuration changed since it was read"
    r"|the VLAN table changed since it was read|Packet Tracer got (this|it) too late.*"
    r"|no answer from Packet Tracer; it may or may not have run|unexpected reply from Packet Tracer"
    r"|a reply for another operation arrived|unexpected read-back from Packet Tracer)\Z")
IOS_WITHHELD = "Packet Tracer reported a problem while typing (details withheld: they may echo a typed secret)"


def _scrub(text: str, op: Op, extra=()) -> str:
    """No secret value may reach a detail line (invariant 9). For typed IOS commands only
    our own fixed texts pass; anything else (PT's own messages) is replaced."""
    if op.kind == "ios_commands":
        return text if _IOS_DETAIL.match(text) else IOS_WITHHELD
    secrets = list(pt_js._secret_values(op)) + [v for v in extra if isinstance(v, str) and v]
    for s in sorted(set(secrets), key=len, reverse=True):
        text = text.replace(s, "<redacted>")
    return text[:300]


def _readback(rows) -> tuple:
    out = []
    for row in rows or ():
        if not isinstance(row, (list, tuple)) or len(row) != 2 or not isinstance(row[0], str):
            raise TypeError("readback")
        k, v = row
        if spec_for(k) is not None:
            v = pt_js.coerce_fact(k, v)
        elif isinstance(v, float) and v.is_integer():
            v = int(v)
        elif v is not None and not isinstance(v, (str, int, bool, float)):
            raise TypeError("readback value")
        out.append((k, v))
    return tuple(out)


def parse_op_reply(raw, op: Op) -> OpResult:
    """The reply to a guarded op as an OpResult. Anything we can't read is "unknown": the op
    may have run, so the caller re-reads; it is never sent again."""
    def unknown(why: str) -> OpResult:
        return OpResult(op.op_id, "unknown", why)

    if raw is None:
        return unknown("no answer from Packet Tracer; it may or may not have run")
    try:
        data = _decode(raw)
    except TransportError as exc:
        return unknown(_scrub(str(exc), op))
    if isinstance(data, str) and data.strip().lower() == "expired":
        return OpResult(op.op_id, "expired", "Packet Tracer got it too late and skipped it")
    if not isinstance(data, dict):
        return unknown("unexpected reply from Packet Tracer")
    if "outcome" not in data and isinstance(data.get("data"), (dict, str)):
        return parse_op_reply(data["data"], op)             # an envelope a sender didn't open
    outcome = data.get("outcome")
    if outcome not in _OUTCOMES:
        return unknown("unexpected reply from Packet Tracer")
    if data.get("op_id") not in (None, op.op_id):
        return unknown("a reply for another operation arrived")
    try:
        readback = _readback(data.get("readback"))
    except TypeError:
        return unknown("unexpected read-back from Packet Tracer")
    detail = data.get("detail")
    read_secrets = [v for k, v in readback if spec_for(k) is not None and spec_for(k).secret]
    detail = _scrub(detail if isinstance(detail, str) else "", op, read_secrets)
    if outcome == "expired" and not detail:
        detail = "Packet Tracer got it too late and skipped it"
    return OpResult(op.op_id, outcome, detail, readback, data.get("duplicate") is True)


class PTLab:
    """The whole open lab, through one bridge."""

    def __init__(self, send_and_wait: SendAndWait, timeout: float = 30.0):
        self._send = send_and_wait
        self.timeout = timeout
        self.last_modes: dict = {}        # from the last read_lab: activity / simulation / realtime

    def read_lab(self, console: bool = False, startup: bool | tuple[str, ...] = (),
                 tier: str = "fast") -> LabState:
        """One call for the whole lab. `console`: also each router/switch's CLI tab text and
        prompt; `startup`: also the startup-config (True = every device). tier "fast": IOS,
        hosts' ports/gateway/DNS/power, topology; "full": also server services and pages.

        One device, section or cable that fails is reported in `errors` (a device or cable:
        complete=False; a section of a host: that host's `unread`), never the whole read."""
        if tier not in ("fast", "full"):
            raise ValueError("tier must be 'fast' or 'full'")
        d = _decode(_ask(self._send, pt_js.read_lab_js(console, startup, tier == "full"), self.timeout))
        try:
            devices, consoles, restarting = [], [], []
            for x in d["devices"]:
                name = str(x["name"])
                up = x.get("up")
                consoles.append((name, ConsoleRead(str(x.get("con", "")), str(x.get("prompt", "")),
                                                   int(up) if isinstance(up, (int, float)) else None,
                                                   None if x.get("startup") is None else str(x["startup"]))))
                run = x.get("run")
                if x.get("booting") or run is None or "hostname" not in run:
                    restarting.append(name)     # S6: while booting the config reads empty
                    continue
                devices.append((name, DeviceState(
                    DeviceIdentity(x["model"], x["serial"], x["hostname"]), run,
                    None if x.get("vlans") is None else tuple(VlanEntry(int(n), str(m)) for n, m in x["vlans"]))))
            hosts, errors = [], [str(e) for e in d.get("errors") or ()]
            for h in d.get("hosts") or ():
                name, state, errs = _host_state(h)
                hosts.append((name, state))
                errors += errs
            topology = _topology(d)
            modes = d.get("modes")
            self.last_modes = dict(modes) if isinstance(modes, dict) else {}
            t = d.get("t")
            return LabState(tuple(devices), tuple(tuple(o) for o in d["others"]),
                            tuple(tuple(lk[:5]) for lk in d["links"]), tuple(consoles), tuple(restarting),
                            hosts=tuple(hosts), topology=topology, complete=not d.get("bad"),
                            errors=tuple(errors), tier=tier,
                            pt_time_ms=int(t) if isinstance(t, (int, float)) and not isinstance(t, bool) else None)
        except (ValueError, KeyError, TypeError, AttributeError):
            raise TransportError("unreadable reply from Packet Tracer") from None

    def modes(self) -> dict:
        """{"activity": .pka open, "simulation": bool, "realtime": bool} (None: not readable)."""
        d = self._call(pt_js.MODES_JS)
        if not isinstance(d, dict):
            raise TransportError("unreadable reply from Packet Tracer")
        return {k: d.get(k) if isinstance(d.get(k), bool) else None for k in ("activity", "simulation", "realtime")}

    def run(self, op: Op) -> OpResult:
        """One guarded call that checks op.guard, applies, and reads back, all inside PT.
        Never re-sent: no reply (or an unreadable one) is outcome "unknown"."""
        try:
            body = pt_js.op_js(op)
        except (pt_js.Unsupported, KeyError, TypeError, ValueError) as exc:
            why = str(exc) if isinstance(exc, pt_js.Unsupported) else "the operation is missing a value"
            return OpResult(op.op_id, "failed", _scrub(why, op))
        expires_at_ms = int(time.time() * 1000 + op.expires_in_s * 1000)
        js = guard.guarded(body, op.op_id, expires_at_ms)
        try:
            raw = _ask(self._send, js, self.timeout)
        except Exception:                  # noqa: BLE001  (any failure here: it may have run)
            raw = None
        return parse_op_reply(raw, op)

    def device(self, name: str) -> PTTransport:
        return PTTransport(name, self._send, self.timeout, from_lab=True)

    def _call(self, js: str, timeout: float | None = None):
        return _decode(_ask(self._send, js, timeout or self.timeout))

    def save_to_bytes(self) -> bytes:
        """The whole lab as Packet Tracer would save it, without changing the active file."""
        name = "__crwSave_" + uuid.uuid4().hex
        g = {"g": name, "name": _js(name)}
        try:
            begin = self._call(_SAVE_BEGIN % g, 120)
            size = begin.get("len") if isinstance(begin, dict) else None
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise TransportError("Packet Tracer gave an unreadable save point")
            out = bytearray()
            for a in range(0, size, SLICE):
                b = min(a + SLICE, size)
                part = self._call(_SAVE_PART % {**g, "a": a, "b": b}, 60)
                if not isinstance(part, list) or len(part) != b - a or \
                        not all(isinstance(x, int) and not isinstance(x, bool) and -128 <= x <= 255 for x in part):
                    raise TransportError("the save point came back incomplete")
                out += bytes((x + 256) % 256 for x in part)      # PT gives signed bytes
        finally:
            try:                         # best effort: the buffer is released whatever happened
                self._call(_SAVE_END % g)
            except Exception:            # noqa: BLE001
                pass
        if len(out) != size or not out:
            raise TransportError("the save point came back incomplete")
        return bytes(out)

    def open_file(self, path: str) -> str:
        """Open a .pkt and return the active file. Packet Tracer discards unsaved
        changes without asking (S12), so callers take a save point first."""
        # Read the active file first (a stalled PT fails here, before anything is queued);
        # the open then runs as one guarded call: skipped if it arrives late, skipped if
        # another file is active by then, run once if delivered twice. Never re-sent.
        before = self.active_file()
        timeout = 120
        js = guard.guarded("var __wantFile = %s;\n" % _js(before) + _OPEN % {"path": _js(path)},
                           uuid.uuid4().hex, int(time.time() * 1000 + timeout * 1000))
        raw = _ask(self._send, js, timeout)
        if raw is None:
            raise TransportError("Packet Tracer did not answer; the file may or may not have opened "
                                 "(read the active file to find out). It is never re-sent.")
        r = _decode(raw)
        if not isinstance(r, dict):
            raise TransportError("unreadable reply from Packet Tracer")
        if r.get("outcome") == "expired":
            raise TransportError("Packet Tracer got the open request too late and did nothing")
        if r.get("outcome") == "unknown":
            raise TransportError("Packet Tracer did not confirm the open; the file may or may not have "
                                 "opened (read the active file to find out). It is never re-sent.")
        if not r.get("ok"):
            raise TransportError(f"Packet Tracer couldn't open the file ({r.get('why') or r.get('ret')})")
        return str(r.get("file", ""))

    def active_file(self) -> str:
        """The file Packet Tracer saves to on Ctrl+S ('' if the lab was never saved)."""
        r = self._call(_ACTIVE)
        if not isinstance(r, str):
            raise TransportError("unreadable reply from Packet Tracer")
        return r
