"""How ciscopktrewind talks to a device. A transport reads state and types commands;
it holds no restore logic (that's apply.py)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from ..ops import Op, OpResult

from ..model import DeviceIdentity, Facts, VlanEntry


class TransportError(Exception):
    """The device couldn't be reached or gave an answer we can't read."""


@dataclass(frozen=True)
class DeviceState:
    identity: DeviceIdentity
    config_text: str = field(repr=False)     # holds secrets: never in a repr or log
    vlans: tuple[VlanEntry, ...] | None = None   # None: this device has no VLAN table we can read
    # 0.3, hosts and servers: their settings (facts.py), sorted by key. Empty for IOS.
    facts: Facts = field(default=(), repr=False)
    # Fact key prefixes that could NOT be read this time (an error, or a slow-tier group
    # skipped this poll). Never diffed: "not read" is not "changed" (audit finding on 0.2).
    unread: tuple[str, ...] = ()


@dataclass(frozen=True)
class CommandResult:
    command: str = field(repr=False)         # may carry a typed secret: never in a repr or log
    status: int                              # 0 accepted; anything else rejected
    output: str = field(default="", repr=False)


class Transport(Protocol):
    def read_state(self) -> DeviceState: ...

    def apply(self, commands: list[tuple[str, str]]) -> list[CommandResult]:
        """Type (mode, command) pairs in order; mode "global" or "" (current sub-mode)."""
        ...


@dataclass(frozen=True)
class ConsoleRead:
    """A device's CLI tab, read in the same call as its config (so a typed command
    can't land on the wrong side of a snapshot)."""

    output: str = field(repr=False)          # raw: may hold a typed secret; never stored as is
    prompt: str = ""
    uptime_ms: int | None = None
    startup: str | None = field(default=None, repr=False)   # only when asked for


@dataclass(frozen=True)
class TopoDevice:
    """A device on the canvas. `key` is store.device_key(model, serial); a device with an
    empty serial gets a key from model + name and is marked `weak_key` (rewind only)."""

    key: str
    name: str
    model: str
    serial: str
    type: int                                # PT getType(): 0 router, 1 switch, 16 multilayer, 8 PC, 9 server, ...
    x: float
    y: float
    power: bool
    weak_key: bool = False


@dataclass(frozen=True)
class TopoLink:
    """A cable, by device KEY (not name) so a rename isn't a re-cable. Ends are sorted."""

    a_key: str
    a_port: str
    b_key: str
    b_port: str
    cable: str                               # PT connection type as text, e.g. "8100" straight


@dataclass(frozen=True)
class TopoNote:
    """A text note on the canvas (S14: add/read/change/remove round-trip on PT 9.0.0)."""

    id: str                                  # PT's canvas item id, e.g. "{18423a20-...}"
    text: str
    x: float
    y: float


@dataclass(frozen=True)
class Topology:
    devices: tuple[TopoDevice, ...]          # sorted by key
    links: tuple[TopoLink, ...]              # sorted
    notes: tuple[TopoNote, ...] = ()         # sorted by id
    description: str | None = None           # the file's network description (None: not read)


@dataclass(frozen=True)
class LabState:
    """Everything one read of the open lab returns.

    `devices`: routers and switches (IOS) as (name in the lab, state).
    `others`: every other device as (name, model, serial); covered by save points for now.
    `links`: cables as (device A, port A, device B, port B, cable type).
    `consoles`: (name, ConsoleRead) for every router and switch (text only when asked for).
    `restarting`: routers and switches that are booting (config not readable yet; S6).
    """

    devices: tuple[tuple[str, DeviceState], ...]
    others: tuple[tuple[str, str, str], ...]
    links: tuple[tuple[str, str, str, str, str], ...]
    consoles: tuple[tuple[str, ConsoleRead], ...] = ()
    restarting: tuple[str, ...] = ()
    # 0.3
    hosts: tuple[tuple[str, DeviceState], ...] = ()   # PCs, laptops, servers: (name, state with facts)
    topology: Topology | None = None                  # None: not read (0.2 transports)
    complete: bool = True                    # False: some part failed to read; the watcher must not diff it
    errors: tuple[str, ...] = ()             # what failed, in plain words (no secrets)
    pt_time_ms: int | None = None            # PT's Date.now() when read; detects gaps between reads
    tier: str = "fast"                       # "fast" or "full": "full" means server services were read too


class LabTransport(Protocol):
    """The whole open lab (0.3; PTLab implements it, tests use fakes)."""

    def read_lab(self, console: bool = False, startup: bool | tuple[str, ...] = (),
                 tier: str = "fast") -> LabState:
        """tier "fast": IOS configs, console, host ports/gateway/DNS, topology (every poll).
        "full": also server services and web pages (every fifth poll, and before any undo)."""
        ...

    def run(self, op: "Op") -> "OpResult":   # one guarded call, never re-sent
        ...

    def save_to_bytes(self) -> bytes: ...

    def open_file(self, path: str) -> str: ...

    def active_file(self) -> str: ...
