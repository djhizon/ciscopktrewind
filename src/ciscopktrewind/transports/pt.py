"""Cisco Packet Tracer, through a Script-Engine bridge.

This module never imports packet-tracer-mcp. It takes a `send_and_wait(js, timeout)`
callable (the shape Mats2208's MCP uses): the JS runs inside PT and must call
`reportResult(text)` once; the callable returns that text, or None on timeout.

Measured on PT 9.0.0 (HANDOFF.md): `device.enterCommand(cmd, mode)` doesn't touch
the console line a student types in; mode "global" resets to global config and ""
keeps the current sub-mode; PT doesn't fall back to global from a sub-mode.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

from ..model import DeviceIdentity, VlanEntry
from . import CommandResult, ConsoleRead, DeviceState, LabState, TransportError

SendAndWait = Callable[[str, float], "str | None"]
_BAD_NAME = re.compile(r"[\x00-\x1f\x7f]")


def _js(value) -> str:
    """Every value that enters generated JS goes through here (never an f-string)."""
    return json.dumps(value, ensure_ascii=True)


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

# Stops at the first rejected command: if `interface X` failed, its sub-commands
# would land in the wrong mode.
_APPLY = """
var d = ipc.network().getDevice(%(dev)s);
if (!d) { reportResult(JSON.stringify({found: false})); }
else {
  var L = %(cmds)s, out = [];
  for (var i = 0; i < L.length; i++) {
    var r = d.enterCommand(L[i][1], L[i][0]);
    out.push([Number(r.first), String(r.second).slice(0, 300)]);
    if (Number(r.first) !== 0) { break; }
  }
  reportResult(JSON.stringify({found: true, results: out}));
}
"""


class PTTransport:
    def __init__(self, device: str, send_and_wait: SendAndWait, timeout: float = 30.0, chunk: int = 150):
        if not isinstance(device, str) or not device or len(device) > 64 or _BAD_NAME.search(device):
            raise ValueError("device name must be 1-64 printable characters")
        self.device = device
        self._send = send_and_wait
        self.timeout = timeout
        self.chunk = chunk

    def _call(self, js: str) -> dict:
        raw = self._send(js, self.timeout)
        if raw is None:
            raise TransportError("Packet Tracer did not answer (is the bridge connected?)")
        if raw.startswith(("PT_ERROR", "ERROR")):
            raise TransportError(f"Packet Tracer reported an error: {raw[:200]}")
        try:
            data = json.loads(raw)
        except ValueError:
            raise TransportError("unreadable reply from Packet Tracer") from None
        if not isinstance(data, dict) or not data.get("found"):
            raise TransportError(f"no device named {self.device!r} in the open lab")
        return data

    def read_state(self) -> DeviceState:
        d = self._call(_READ % {"dev": _js(self.device)})
        run = d.get("run")
        if not isinstance(run, str) or "hostname" not in run:
            raise TransportError("the device didn't return a running-config")
        vlans = d.get("vlans")
        table = None if vlans is None else tuple(VlanEntry(int(n), str(name)) for n, name in vlans)
        return DeviceState(DeviceIdentity(str(d["model"]), str(d["serial"]), str(d["hostname"])), run, table)

    def apply(self, commands: list[tuple[str, str]]) -> list[CommandResult]:
        results: list[CommandResult] = []
        for start in range(0, len(commands), self.chunk):
            part = [[mode, cmd] for mode, cmd in commands[start:start + self.chunk]]
            d = self._call(_APPLY % {"dev": _js(self.device), "cmds": _js(part)})
            got = d.get("results")
            if not isinstance(got, list) or len(got) > len(part):
                raise TransportError("unexpected reply while typing commands")
            results += [CommandResult(part[i][1], int(s), str(o)) for i, (s, o) in enumerate(got)]
            if len(got) < len(part):            # stopped at a rejected command
                break
        return results


# Measured (S10): one call reads the whole lab in ~16 ms (4 devices) to ~41 ms (19).
# Device types: 0 router, 1 switch, 16 multilayer switch run IOS; the hidden
# "Power Distribution Device" is skipped.
_READ_LAB = """
var OPT = %(opt)s;
var net = ipc.network(), out = {devices: [], others: [], links: []};
function v(o, m) { try { return (o && typeof o[m] === 'function') ? o[m]() : null; } catch (e) { return null; } }
for (var i = 0; i < net.getDeviceCount(); i++) {
  var d = net.getDeviceAt(i), name = String(d.getName()), type = v(d, 'getType');
  if (name.indexOf('Power Distribution') === 0) { continue; }
  var ident = {name: name, model: String(d.getModel()), serial: String(v(d, 'getSerialNumber') || ''),
               hostname: String(v(d, 'getHostName') || name)};
  if ((type === 0 || type === 1 || type === 16) && typeof d.enterCommand === 'function') {
    ident.booting = v(d, 'isBooting') === true;
    ident.up = v(d, 'getUpTime');
    if (OPT.console) { var cl = v(d, 'getCommandLine');
      if (cl) { ident.con = String(v(cl, 'getOutput') || ''); ident.prompt = String(v(cl, 'getPrompt') || ''); } }
    if (!ident.booting) {
      ident.run = String(d.enterCommand('show running-config', 'enable').second);
      if (OPT.startup === true || OPT.startup.indexOf(name) >= 0) {
        ident.startup = String(d.enterCommand('show startup-config', 'enable').second); }
      var vm = null; try { vm = d.getProcess('VlanManager'); } catch (e) { vm = null; }
      if (vm) { ident.vlans = []; for (var k = 0; k < vm.getVlanCount(); k++) {
        var x = vm.getVlanAt(k); ident.vlans.push([x.getVlanNumber(), String(x.getName())]); } }
    }
    out.devices.push(ident);
  } else { out.others.push([name, ident.model, ident.serial]); }
}
for (var k = 0; k < net.getLinkCount(); k++) { var l = net.getLinkAt(k); try {
  out.links.push([String(l.getPort1().getOwnerDevice().getName()), String(l.getPort1().getName()),
                  String(l.getPort2().getOwnerDevice().getName()), String(l.getPort2().getName()),
                  String(l.getConnectionType())]); } catch (e) {} }
reportResult(JSON.stringify(out));
"""



# Save points (S12): fileSaveToBytes leaves the student's active file alone; fileSaveAs*
# would retarget it. Bytes come back in slices so each reply stays far below the
# bridge's 1 MiB limit (a byte is up to 5 characters of JSON).
_SAVE_BEGIN = "__crwSave = ipc.appWindow().fileSaveToBytes(); reportResult(JSON.stringify({len: __crwSave.length}));"
_SAVE_PART = "reportResult(JSON.stringify([].slice.call(__crwSave, %(a)d, %(b)d)));"
_SAVE_END = "__crwSave = null; reportResult('1');"
_OPEN = """
var fm = ipc.systemFileManager(), p = %(path)s;
if (!fm.fileExists(p)) { reportResult(JSON.stringify({ok: false, why: 'missing'})); }
else { var r = ipc.appWindow().fileOpen(p); var f = ipc.appWindow().getActiveFile();
  reportResult(JSON.stringify({ok: String(r) === '0', ret: String(r), file: f ? String(f.getSavedFilename()) : ''})); }
"""
_ACTIVE = "var f = ipc.appWindow().getActiveFile(); reportResult(JSON.stringify(f ? String(f.getSavedFilename()) : ''));"
SLICE = 150_000


class PTLab:
    """The whole open lab, through one bridge."""

    def __init__(self, send_and_wait: SendAndWait, timeout: float = 30.0):
        self._send = send_and_wait
        self.timeout = timeout

    def read_lab(self, console: bool = False, startup: bool | tuple[str, ...] = ()) -> LabState:
        """One call for the whole lab, with each router/switch's uptime. `console`: also its
        CLI tab text and prompt; `startup`: also the startup-config (True = every device)."""
        opt = _js({"console": bool(console), "startup": True if startup is True else list(startup or ())})
        raw = self._send(_READ_LAB % {"opt": opt}, self.timeout)
        if raw is None:
            raise TransportError("Packet Tracer did not answer (is the bridge connected?)")
        if raw.startswith(("PT_ERROR", "ERROR")):
            raise TransportError(f"Packet Tracer reported an error: {raw[:200]}")
        try:
            d = json.loads(raw)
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
            return LabState(tuple(devices), tuple(tuple(o) for o in d["others"]),
                            tuple(tuple(l) for l in d["links"]), tuple(consoles), tuple(restarting))
        except (ValueError, KeyError, TypeError):
            raise TransportError("unreadable reply from Packet Tracer") from None

    def device(self, name: str) -> PTTransport:
        return PTTransport(name, self._send, self.timeout)

    def _call(self, js: str, timeout: float | None = None):
        raw = self._send(js, timeout or self.timeout)
        if raw is None:
            raise TransportError("Packet Tracer did not answer (is the bridge connected?)")
        if raw.startswith(("PT_ERROR", "ERROR")):
            raise TransportError(f"Packet Tracer reported an error: {raw[:200]}")
        try:
            return json.loads(raw)
        except ValueError:
            raise TransportError("unreadable reply from Packet Tracer") from None

    def save_to_bytes(self) -> bytes:
        """The whole lab as Packet Tracer would save it, without changing the active file."""
        size = self._call(_SAVE_BEGIN, 120)["len"]
        try:
            out = bytearray()
            for a in range(0, size, SLICE):
                part = self._call(_SAVE_PART % {"a": a, "b": min(a + SLICE, size)}, 60)
                out += bytes((b + 256) % 256 for b in part)      # PT gives signed bytes
        finally:
            self._call(_SAVE_END)
        if len(out) != size or not out:
            raise TransportError("the save point came back incomplete")
        return bytes(out)

    def open_file(self, path: str) -> str:
        """Open a .pkt and return the active file. Packet Tracer discards unsaved
        changes without asking (S12), so callers take a save point first."""
        r = self._call(_OPEN % {"path": _js(path)}, 120)
        if not r.get("ok"):
            raise TransportError(f"Packet Tracer couldn't open the file ({r.get('why') or r.get('ret')})")
        return r["file"]

    def active_file(self) -> str:
        """The file Packet Tracer saves to on Ctrl+S ('' if the lab was never saved)."""
        return self._call(_ACTIVE)

