"""Data types. Frozen dataclasses only: no I/O and no logic beyond construction.

Types for applying and verifying arrive with the modules that produce them
(apply.py, verify.py), not before.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Union

# One setting of a non-IOS device or service, e.g. ("port.FastEthernet0.ip", "192.168.1.50").
# Values are JSON scalars; lists are stored as canonical JSON text. Keys and their meaning
# are defined in facts.py (SCHEMA). `Facts` is always sorted by key, keys unique.
FactValue = Union[str, int, bool]
Facts = tuple[tuple[str, FactValue], ...]


@dataclass(frozen=True)
class ConfigNode:
    """One config line and the lines indented under it.

    `text` has no leading indentation. A banner is a single node whose text spans
    several lines, delimiters included (e.g. "banner motd ^CHello\\nWorld^C").
    """

    text: str = field(repr=False)            # may hold a secret: never in a repr or log
    children: tuple[ConfigNode, ...] = field(default=(), repr=False)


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
    # 0.3: settings of PCs, servers and services (facts.py). Empty for routers and
    # switches and for every 0.1/0.2 snapshot, whose ids and file format stay unchanged
    # (format 1). A snapshot with facts is stored as format 2 with a different id
    # domain (store.py). May hold secrets (FTP/email passwords, NTP key): never in a repr.
    facts: Facts = field(default=(), repr=False)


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
    line: str = field(repr=False)            # may hold a secret: never in a repr or log
    children: tuple[ConfigNode, ...] = field(default=(), repr=False)
    reason: str = ""


@dataclass(frozen=True)
class RestorePlan:
    """The ordered steps that turn the current state into the target state."""

    steps: tuple[Step, ...]
    base_hash: str
    target_hash: str
