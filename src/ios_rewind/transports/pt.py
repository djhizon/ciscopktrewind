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
from . import CommandResult, DeviceState, TransportError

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
