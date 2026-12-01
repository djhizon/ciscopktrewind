"""Restore a device to a snapshot, safely, and prove it.

The order is the safety story:
 1. read the device; refuse if it isn't the snapshot's device (model + serial);
 2. store the current state first, so the restore itself can be undone;
 3. plan; an imported snapshot (pasted, loaded from a file) needs explicit confirmation;
 4. re-read right before typing and refuse if the device changed since the plan;
 5. type the plan (never `end`), then read back and verify.
Nothing here reports success without step 5 saying so.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .model import RestorePlan, Snapshot
from .normalize import state_digest
from .plan import plan, to_commands
from .store import SnapshotStore, device_key, new_snapshot
from .transports import CommandResult, DeviceState, Transport, TransportError
from .verify import VerificationResult, verify

Outcome = Literal["verified", "planned", "nothing-to-do", "refused", "failed"]


class RestoreRefused(Exception):
    """A safety rule stopped the restore before anything was typed."""


@dataclass(frozen=True)
class RestoreResult:
    outcome: Outcome
    plan: RestorePlan | None
    applied: tuple[CommandResult, ...]
    verification: VerificationResult | None
    safety_snapshot_id: str | None
    detail: str = ""

    @property
    def rejected(self) -> tuple[CommandResult, ...]:
        return tuple(r for r in self.applied if r.status != 0)


def restore(
    transport: Transport,
    target: Snapshot,
    store: SnapshotStore,
    *,
    dry_run: bool = False,
    confirm_imported: bool = False,
    source: str = "ciscopktrewind",
) -> RestoreResult:
    state = transport.read_state()
    if device_key(state.identity) != device_key(target.identity):
        raise RestoreRefused(
            f"snapshot is for {target.identity.model} {target.identity.serial}, "
            f"device is {state.identity.model} {state.identity.serial}"
        )

    before = _snapshot_of(state, f"{source}: before restore")

    # VLANs are planned only when both sides have a table. A snapshot without one
    # (a pasted config) means "unknown", never "delete every VLAN".
    use_vlans = state.vlans is not None and bool(target.vlans)
    p = plan(state.config_text, target.config_text,
             state.vlans if use_vlans else None, target.vlans if use_vlans else None)
    if not p.steps:
        v = verify(state.config_text, state.vlans, target)
        return RestoreResult("nothing-to-do" if v.verified else "failed", p, (), v, None, v.detail)
    if dry_run:                          # a preview, allowed for any snapshot; types and saves nothing
        return RestoreResult("planned", p, (), None, None, f"{len(p.steps)} step(s) planned")
    if target.origin == "imported" and not confirm_imported:
        raise RestoreRefused("this snapshot was imported, not read from the device; "
                             "review the plan and confirm to restore it")

    now = transport.read_state()
    if state_digest(now.config_text, now.vlans or ()) != state_digest(state.config_text, state.vlans or ()):
        raise RestoreRefused("the device changed since the plan was made; run the restore again")
    store.save(before)                   # so the restore itself can be undone
    applied = tuple(transport.apply(to_commands(p)))
    try:
        after = transport.read_state()
        rejected = sum(1 for r in applied if r.status != 0)
        v = verify(after.config_text, after.vlans, target, rejected=rejected)
        store.save(_snapshot_of(after, f"{source}: after restore"))
    except TransportError as exc:
        v = verify(None, None, target)
        return RestoreResult("failed", p, applied, v, before.id, f"could not read the device back: {exc}")
    return RestoreResult("verified" if v.verified else "failed", p, applied, v, before.id, v.detail)


def _snapshot_of(state: DeviceState, source: str) -> Snapshot:
    return new_snapshot(state.config_text, state.vlans or (), state.identity, source=source)
