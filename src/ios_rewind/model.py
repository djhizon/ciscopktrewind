"""Data types. Frozen dataclasses only: no I/O and no logic beyond construction.

Types for applying and verifying arrive with the modules that produce them
(apply.py, verify.py), not before.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True)
class ConfigNode:
    """One config line and the lines indented under it.

    `text` has no leading indentation. A banner is a single node whose text spans
    several lines, delimiters included (e.g. "banner motd ^CHello\\nWorld^C").
    """

    text: str
    children: tuple[ConfigNode, ...] = ()


@dataclass(frozen=True)
class ConfigTree:
    """A whole config as top-level nodes, in device order. Duplicates are kept."""

    nodes: tuple[ConfigNode, ...] = ()


@dataclass(frozen=True)
class VlanEntry:
    """One row of a switch's VLAN database.

    Measured on Packet Tracer 9.0.0: a 2960 keeps VLANs out of running-config
    entirely, so a snapshot carries this table next to the config text.
    """

    number: int
    name: str


@dataclass(frozen=True)
class DeviceIdentity:
    """Which device a snapshot belongs to. A restore refuses a different device."""

    model: str
    serial: str
    hostname: str


@dataclass(frozen=True)
class Snapshot:
    """A device's state at one moment, as read from the device.

    `id` is `normalize.state_digest(config_text, vlans)`: equal ids mean equal
    canonical state. `origin` is "captured" for reads from a device and
    "imported" for anything loaded from a file, which a restore treats with
    more suspicion.
    """

    id: str
    config_text: str = field(repr=False)     # holds secrets: never in a repr or log
    vlans: tuple[VlanEntry, ...]
    identity: DeviceIdentity
    source: str
    origin: Literal["captured", "imported"]
    taken_at: str


@dataclass(frozen=True)
class Step:
    """One change in a restore plan.

    `parent` is the path of container lines to enter first (empty for a global
    line). `children` is set when the step adds a whole block (the line plus
    everything under it, typed in order). `phase` orders steps safely:
    1 remove inside containers, 2 remove global lines/blocks,
    3 add global lines/blocks, 4 add inside containers. So references go
    before what they refer to on removal, and after it on addition.
    """

    phase: int
    parent: tuple[str, ...]
    line: str
    children: tuple[ConfigNode, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class RestorePlan:
    """The ordered steps that turn the current state into the target state."""

    steps: tuple[Step, ...]
    base_hash: str
    target_hash: str
