"""How ciscopktrewind talks to a device. A transport reads state and types commands;
it holds no restore logic (that's apply.py)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..model import DeviceIdentity, VlanEntry


class TransportError(Exception):
    """The device couldn't be reached or gave an answer we can't read."""


@dataclass(frozen=True)
class DeviceState:
    identity: DeviceIdentity
    config_text: str
    vlans: tuple[VlanEntry, ...] | None      # None: this device has no VLAN table we can read


@dataclass(frozen=True)
class CommandResult:
    command: str
    status: int                              # 0 accepted; anything else rejected
    output: str = ""


class Transport(Protocol):
    def read_state(self) -> DeviceState: ...

    def apply(self, commands: list[tuple[str, str]]) -> list[CommandResult]:
        """Type (mode, command) pairs in order; mode "global" or "" (current sub-mode)."""
        ...


@dataclass(frozen=True)
class LabState:
    """Everything one read of the open lab returns.

    `devices`: routers and switches (IOS) as (name in the lab, state).
    `others`: every other device as (name, model, serial); covered by save points for now.
    `links`: cables as (device A, port A, device B, port B, cable type).
    """

    devices: tuple[tuple[str, DeviceState], ...]
    others: tuple[tuple[str, str, str], ...]
    links: tuple[tuple[str, str, str, str, str], ...]
