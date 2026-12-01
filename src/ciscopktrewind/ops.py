"""Operations: every change ciscopktrewind makes to the lab, as data (0.3 contract).

Producers (apply.py, topology.py, facts.py) build `Op`s; the PT transport runs them;
nothing else talks to Packet Tracer to change it. The rules that make this safe even
when PT answers late or twice (spike S13, audit 2026-12-01):

  - One Op = ONE bridge call that checks its Guard, applies, and reads back, all inside
    Packet Tracer. Nothing can happen between the check and the change.
  - An Op whose reply didn't arrive is NEVER sent again. The caller re-reads the lab and
    decides (OpResult outcome "unknown" -> reconcile).
  - Each Op carries an op_id; PT remembers the ids it ran (a ledger in a JS global), so a
    duplicate delivery returns the first result instead of running twice.
  - Each Op carries an expiry; if PT gets it after that, it does nothing.
  - Ops never type `end` or `write memory` (ADR 10), never touch the CLI tab's line.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from .model import FactValue

OpKind = Literal[
    "ios_commands",      # args: commands=[[mode, line], ...] (mode "global" or ""), typed via enterCommand
    "set_facts",         # args: facts=[[key, value], ...] in SCHEMA setter order (facts.to_ops)
    "remove_facts",      # args: keys=[key, ...] (list entries: DNS record, FTP user, DHCP pool, web page)
    "link_create",       # args: a_port, b_key, b_name, b_serial, b_port, cable (int: createLink enum);
                         #   PT refuses (refused-stale) if b_name's serial != b_serial
    "link_delete",       # args: a_port  (the link on device_name/a_port)
    "device_remove",     # args: {} (device_name must still have serial guard.serial)
    "device_rename",     # args: new_name
    "device_move",       # args: x, y
    "device_power",      # args: on (bool)
    "note_add",          # args: text, x, y   (device_key/device_name are "" for canvas ops)
    "note_remove",       # args: note_id
    "note_change",       # args: note_id, text
    "description_set",   # args: text
]


@dataclass(frozen=True)
class Guard:
    """What must still be true in PT for the Op to run (checked in the same call)."""

    serial: str | None = None            # the device named device_name must have this serial
    # Expected current value per fact key / "config" (FNV-1a 32 of the RAW running-config
    # text, verify.fnv1a32) / "vlans" (verify.fnv1a32 of verify.vlan_text(table): the VLAN
    # table, which isn't in running-config) / "link:<port>" ("" = free, or "<peer device
    # name>:<peer port>" = linked to exactly that) on device_name / "peer_link:<device
    # name>:<port>" ("" = free) on another device / "note:<note id>" (its current text; None
    # = no such note) / "description" (the lab's current description) / "name_free:<name>" (value True = no
    # device has that name, or only the device with guard.serial has it). A value of None
    # means "this key must NOT exist" (an entry
    # about to be re-added). Any mismatch -> outcome "refused-stale", nothing changed.
    # May hold secret values (guarding a password key): hidden from repr.
    expect: tuple[tuple[str, FactValue | None], ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class Op:
    op_id: str                           # unique (uuid hex); also the ledger key inside PT
    kind: OpKind
    device_key: str                      # store.device_key; for messages and the timeline
    device_name: str                     # the name PT knows it by right now
    args: dict = field(default_factory=dict, repr=False)   # may hold secrets (restored passwords)
    guard: Guard = Guard()
    expires_in_s: float = 20.0           # PT ignores the Op if it arrives later than this


Outcome = Literal[
    "applied",           # ran, and the read-back matches what was asked
    "partial",           # ran, but some part didn't take (detail says which)
    "refused-stale",     # guard said the lab changed since we looked: nothing done
    "refused-missing",   # device/port/link not found: nothing done
    "expired",           # PT got it too late and skipped it: nothing done
    "unknown",           # no reply; it may or may not have run. Re-read; never re-send.
    "failed",            # PT reported an error before changing anything
]


@dataclass(frozen=True)
class OpResult:
    op_id: str
    outcome: Outcome
    detail: str = ""                     # plain words, no secrets
    readback: tuple[tuple[str, FactValue], ...] = field(default=(), repr=False)
    duplicate: bool = False              # PT had already run this op_id (ledger hit)
