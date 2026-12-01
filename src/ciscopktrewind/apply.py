"""Restore a device to a snapshot, safely, and prove it.

The order is the safety story:
 1. read the device; refuse if it isn't the snapshot's device (model + serial);
 2. store the current state first, so the restore itself can be undone;
 3. plan; an imported snapshot (pasted, loaded from a file) needs explicit confirmation;
 4. re-read right before typing and refuse if the device changed since the plan;
 5. type the plan (never `end`), then read back and verify.
Nothing here reports success without step 5 saying so.

`restore` is the 0.2 path (a per-device Transport that types commands). 0.3 adds, beside
it, the Op paths (ops.py) on a LabTransport: `restore_ios`, `restore_facts`,
`apply_topology` and `redo`. There steps 4 and 5 are one guarded call per chunk (the
stale check happens inside Packet Tracer, in the same call as the change), and an
unknown outcome is resolved by re-reading, never by sending again.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from . import facts as factsmod
from . import topology as topomod
from .model import Facts, RestorePlan, Snapshot
from .normalize import state_digest
from .ops import Guard, Op, OpResult
from .plan import plan, to_commands
from .redact import redact_command
from .store import SnapshotStore, StoreError, device_key, new_snapshot
from .transports import CommandResult, DeviceState, LabState, Transport, TransportError
from .verify import (VerificationResult, config_guard, fact_label, fnv1a32, topology_facet, topology_reached,
                     verify, vlan_text)

# 0.2 outcomes, plus (0.3, Op paths only) "refused-stale" (the device changed since we
# looked: nothing typed), "not-applied" (PT did nothing: expired, missing, error, or an
# unknown outcome that the read-back shows didn't happen) and "partial" (some of it
# happened: the residual is in `verification`, the safety snapshot exists). Op paths and,
# for an unknown apply, the 0.2 restore() return these too.
Outcome = Literal["verified", "planned", "nothing-to-do", "refused", "refused-stale",
                  "not-applied", "partial", "failed"]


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
    # 0.3
    plan_hash: str = ""                  # bind a confirmation to exactly this plan (expected_plan_hash)
    op_ids: tuple[str, ...] = ()         # Ops sent (even with an unknown outcome): link them to the intent
    also: tuple[str, ...] = ()           # "This also takes back ..." lines (defect 7), print before asking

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
    expected_plan_hash: str | None = None,
    also_reverts: Sequence = (),
) -> RestoreResult:
    """0.2 path (a single-device Transport that types commands). Refusals raise RestoreRefused."""
    also = also_takes_back(also_reverts)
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
    ph = plan_hash(commands=to_commands(p), base=p.base_hash)
    if not p.steps:
        v = verify(state.config_text, state.vlans, target)
        return RestoreResult("nothing-to-do" if v.verified else "failed", p, (), v, None, v.detail,
                             plan_hash=ph, also=also)
    if dry_run:                          # a preview, allowed for any snapshot; types and saves nothing
        return RestoreResult("planned", p, (), None, None, f"{len(p.steps)} step(s) planned",
                             plan_hash=ph, also=also)
    if expected_plan_hash is not None and expected_plan_hash != ph:
        raise RestoreRefused(LAB_CHANGED)
    if target.origin == "imported" and not confirm_imported:
        raise RestoreRefused("this snapshot was imported, not read from the device; "
                             "review the plan and confirm to restore it")

    now = transport.read_state()
    if state_digest(now.config_text, now.vlans or ()) != state_digest(state.config_text, state.vlans or ()):
        raise RestoreRefused("the device changed since the plan was made; run the restore again")
    store.save(before)                   # so the restore itself can be undone
    try:
        applied = tuple(transport.apply(to_commands(p)))
    except TransportError as exc:        # no reply: some chunks may have run. Never re-send; re-read.
        return _restore_unknown(transport, target, store, p, before, ph, also, source, exc)
    try:
        after = transport.read_state()
        rejected = sum(1 for r in applied if r.status != 0)
        v = verify(after.config_text, after.vlans, target, rejected=rejected)
        store.save(_snapshot_of(after, f"{source}: after restore"))
    except TransportError as exc:
        v = verify(None, None, target)
        return RestoreResult("failed", p, applied, v, before.id, f"could not read the device back: {exc}",
                             plan_hash=ph, also=also)
    return RestoreResult("verified" if v.verified else "failed", p, applied, v, before.id, v.detail,
                         plan_hash=ph, also=also)


def _restore_unknown(transport, target, store, p, before, ph, also, source, exc) -> RestoreResult:
    """transport.apply got no answer: the outcome is unknown. Re-read (never re-send) and say
    verified / not-applied / partial."""
    base = dict(plan_hash=ph, also=also)
    try:
        after = transport.read_state()
        v = verify(after.config_text, after.vlans, target)
        if v.verified:
            store.save(_snapshot_of(after, f"{source}: after restore"))
            return RestoreResult("verified", p, (), v, before.id, v.detail, **base)
        untouched = state_digest(after.config_text, after.vlans or ()) == state_digest(before.config_text, before.vlans or ())
        store.save(_snapshot_of(after, f"{source}: after restore"))
    except TransportError:
        v = verify(None, None, target)
        return RestoreResult("failed", p, (), v, before.id,
                             f"no answer from the device ({exc}) and it could not be read back; "
                             "it may or may not have changed", **base)
    if untouched:
        return RestoreResult("not-applied", p, (), v, before.id,
                             "the device reads the same as before: the change didn't happen. "
                             "Run the command again.", **base)
    return RestoreResult("partial", p, (), v, before.id,
                         "only part of it happened; the device is partly restored. "
                         "Run the command again to finish, or use rewind.", **base)


def _snapshot_of(state: DeviceState, source: str) -> Snapshot:
    return new_snapshot(state.config_text, state.vlans or (), state.identity, source=source)


# =====================================================================================
# 0.3: every change through Ops (ops.py), one guarded call each, never re-sent.
#
# Shared rules for restore_ios / restore_facts / apply_topology / redo:
#  - refusals are results (outcome "refused" / "refused-stale"), not exceptions, so the
#    API and MCP layers can report them; only a failed first read raises TransportError
#    (nothing was sent);
#  - `expected_plan_hash` binds a "yes" to exactly what was shown (defect 13): if the plan
#    computed now differs, nothing is sent and the detail is LAB_CHANGED;
#  - Ops run in order and stop at the first outcome that isn't "applied" (a ledger
#    duplicate counts as applied: PT returned the first run's result);
#  - an "unknown" outcome is resolved by re-reading, never by sending again: reached ->
#    verified/checked, untouched -> "not-applied", anything else -> "partial";
#  - `op_ids` lists every Op sent (also the unknown one) so the caller's intent entry can
#    be linked (defect 5); the caller writes the intent and the timeline.
# =====================================================================================

LAB_CHANGED = "the lab changed since you confirmed; run the command again"

ChangeOutcome = Literal["checked", "planned", "nothing-to-do", "refused", "refused-stale",
                        "not-applied", "partial", "failed"]


@dataclass(frozen=True)
class ChangeResult:
    """Result of restore_facts / apply_topology. Every string is plain words without secrets."""

    outcome: ChangeOutcome
    detail: str = ""
    steps: tuple[str, ...] = ()          # what is (or would be) done, one line each
    residual: tuple[str, ...] = ()       # what is still different afterwards (labels, no values)
    op_ids: tuple[str, ...] = ()
    plan_hash: str = ""
    also: tuple[str, ...] = ()           # "This also takes back ..." lines
    cant_undo: tuple[str, ...] = ()      # labels of settings undo can't put back (use rewind)
    safety_snapshot_id: str | None = None   # restore_facts: the device's settings before, stored first

    @property
    def ok(self) -> bool:
        return self.outcome in ("checked", "nothing-to-do")


# --- plan hash (defect 13) -----------------------------------------------------------

def _secret_hash(value) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(value).encode("utf-8")).hexdigest()


def plan_hash(*, commands: Sequence[tuple[str, str]] = (), fact_changes: Sequence = (),
              topology_ops: Sequence[Op] = (), base: str = "") -> str:
    """A short (16 hex) stable hash of exactly what will be done: IOS (mode, command) pairs,
    facts changes (key, expected current value, new value) and topology Ops (kind, device,
    args, guard; never the random op_id or expiry). `base` is the state the plan starts from
    (IOS: the full state digest, VLANs included). Secret values are replaced by their own
    hash before hashing: a command that redaction would touch, and a fact whose SCHEMA entry
    is secret or unknown (fail closed).

    Accepted limit (lead, 2026-12-01): a secret's hash still lets someone holding the plan
    hash test password guesses offline. Snapshot ids (sha256 of the raw config) already
    allow the same, so the plan hash adds no new exposure; it never contains a raw secret."""
    ios = []
    for mode, cmd in commands:
        ios.append([mode, _secret_hash(cmd) if redact_command(cmd) != cmd else cmd])
    fc = []
    for c in fact_changes:
        spec = factsmod.spec_for(c.key)
        hide = spec is None or spec.secret
        fc.append([c.key] + [(_secret_hash(v) if hide and v is not None else v) for v in (c.before, c.after)])
    topo = []
    for op in topology_ops:
        topo.append([op.kind, op.device_key, op.device_name, op.args,
                     op.guard.serial, [list(e) for e in op.guard.expect]])
    payload = {"v": 1, "base": base, "ios": ios, "facts": fc, "topo": topo}
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


# --- defect 7: say what else comes back ------------------------------------------------

def also_takes_back(also_reverts: Sequence, timeline: Sequence[dict] | None = None) -> tuple[str, ...]:
    """Lines the caller prints before asking. Items may be entry numbers (timeline.Choice.
    also_reverts: looked up in `timeline`, 1-based), (number, entry) pairs, or entry dicts
    (optionally with "number"). Timeline summaries are already free of secrets (invariant 9)."""
    lines = []
    for item in also_reverts:
        if isinstance(item, int):
            number = item
            entry = timeline[item - 1] if timeline is not None and 1 <= item <= len(timeline) else None
        elif isinstance(item, tuple):
            number, entry = item
        else:
            number, entry = item.get("number"), item
        if not isinstance(entry, dict):
            lines.append(f"This also takes back change #{number}")
            continue
        what = entry.get("summary") or entry.get("kind") or "a change"
        device = entry.get("device")
        if device and not str(what).startswith(str(device)):
            what = f"{device}: {what}"
        lines.append(f"This also takes back #{number}: {what}" if number else f"This also takes back: {what}")
    return tuple(lines)


# --- running Ops ------------------------------------------------------------------------

_NOTHING_DONE = {
    "refused-stale": "{name} changed after it was read (was someone working on it?), so nothing was "
                     "changed. Run the command again.",
    "refused-missing": "{name}, or the port or cable it needs, isn't there any more, so nothing was changed.",
    "expired": "Packet Tracer got the request too late and skipped it, so nothing was changed. "
               "Run the command again.",
    "failed": "Packet Tracer reported an error before changing anything, so nothing was changed.",
}


def _new_id() -> str:
    return uuid.uuid4().hex


def _run(lab, op: Op) -> OpResult:
    try:
        return lab.run(op)
    except TransportError as exc:        # no reply: it may or may not have run. Never re-send.
        return OpResult(op.op_id, "unknown", f"no answer from Packet Tracer ({exc})")


def _run_all(lab, ops: Sequence[Op]) -> tuple[list[str], list[OpResult]]:
    sent, results = [], []
    for op in ops:
        r = _run(lab, op)
        sent.append(op.op_id)
        results.append(r)
        if r.outcome != "applied":
            break
    return sent, results


def _nothing_done_detail(r: OpResult, name: str) -> str:
    text = _NOTHING_DONE[r.outcome].format(name=name)
    if r.detail and r.outcome in ("refused-missing", "failed"):
        text += f" ({r.detail})"
    return text


def _find(states: Sequence[tuple[str, DeviceState]], key: str | None, name: str | None = None):
    for n, st in states:
        if key is not None and device_key(st.identity) == key:
            return n, st
    if key is None and name is not None:
        for n, st in states:
            if n == name:
                return n, st
        for n, st in states:
            if n.lower() == name.lower():
                return n, st
    return None, None


def _after_note(store: SnapshotStore, snap: Snapshot) -> str:
    """Save the after-restore snapshot; a StoreError must not lose the result and op_ids."""
    try:
        store.save(snap)
    except StoreError as exc:
        return f" (the after-restore snapshot couldn't be saved: {exc})"
    return ""


# --- IOS restore through Ops ------------------------------------------------------------

_VLAN_LINE = re.compile(r"(?:no )?vlan \d+")


def _has_vlan_step(steps) -> bool:
    return any(not s.parent and _VLAN_LINE.fullmatch(s.line) for s in steps)


def _chunks(p: RestorePlan, limit: int) -> list[tuple[tuple, list[tuple[str, str]]]]:
    """(steps, commands) per chunk, split at step boundaries only (every step re-enters its
    parents from global config, so a chunk never depends on the mode the previous one left)."""
    out: list[tuple[tuple, list[tuple[str, str]]]] = []
    steps: list = []
    cmds: list[tuple[str, str]] = []
    for step in p.steps:
        mine = to_commands(RestorePlan((step,), p.base_hash, p.target_hash))
        if cmds and len(cmds) + len(mine) > limit:
            out.append((tuple(steps), cmds))
            steps, cmds = [], []
        steps.append(step)
        cmds.extend(mine)
    if cmds:
        out.append((tuple(steps), cmds))
    return out


def _vlan_guard(vlans) -> str | None:
    return None if vlans is None else fnv1a32(vlan_text(vlans))


def _read_ios(lab, key: str):
    """(name, state, names restarting). Raises TransportError if the device is missing from
    a read that wasn't complete (unknown is not "deleted")."""
    state: LabState = lab.read_lab(tier="fast")
    name, st = _find(state.devices, key)
    restarting = tuple(state.restarting)
    if st is None and not restarting and not state.complete:
        raise TransportError("part of the lab couldn't be read: " + "; ".join(state.errors))
    return name, st, restarting


def _ios_unavailable(label: str, name, restarting, missing: str) -> str | None:
    """Plain words when the device can't be restored now, else None."""
    if name is not None and name in restarting:
        return f"{name} is restarting; try again when it has booted"
    if name is None:
        for r in restarting:
            if r.lower() == str(label).lower():
                return f"{r} is restarting; try again when it has booted"
        if restarting:
            return (f"{label} can't be read right now ({', '.join(restarting)} restarting); "
                    "try again when it has booted")
        return missing
    return None


def _unrecorded_lines(state: DeviceState, recorded: Snapshot, label: str) -> tuple[str, ...]:
    """Lines for work on the device that the timeline has no entry for (defect 7)."""
    use_vlans = state.vlans is not None and bool(recorded.vlans)
    # An unreadable VLAN table is "unknown", never "empty": compare the config only then.
    extra = plan(recorded.config_text, state.config_text,
                 recorded.vlans if use_vlans else None, state.vlans if use_vlans else None)
    cmds = [redact_command(c) for _, c in to_commands(extra)]
    if not cmds:
        return ()
    shown = "; ".join(cmds[:5]) + (f"; +{len(cmds) - 5} more" if len(cmds) > 5 else "")
    return (f"This also takes back work on {label} that isn't in the history yet: {shown}",)


def _recorded_from_timeline(store: SnapshotStore, identity, timeline: Sequence[dict]) -> Snapshot | None:
    """The latest IOS state the timeline knows for this device (its newest finished entry's
    `to` snapshot), or None when there is none or it can't be loaded."""
    key = device_key(identity)
    for e in reversed(timeline):
        if not isinstance(e, dict) or e.get("kind") in ("intent", "abandoned", "savepoint"):
            continue
        if e.get("kind") == "rewind" and e.get("result", "checked") == "checked":
            keys = e.get("keys")
            if not keys or not isinstance(keys, (list, tuple)) or key in keys:
                return None                 # a rewind reset this device: nothing recorded after it
            continue
        if e.get("scope", "ios") != "ios" or e.get("result", "checked") != "checked":
            continue
        if e.get("key") != key or not e.get("to"):
            continue
        try:
            return store.load(identity, str(e["to"]))
        except (StoreError, OSError, ValueError, KeyError):
            return None
    return None


def restore_ios(
    lab,
    target: Snapshot,
    store: SnapshotStore,
    *,
    dry_run: bool = False,
    confirm_imported: bool = False,
    source: str = "ciscopktrewind",
    expected_plan_hash: str | None = None,
    also_reverts: Sequence = (),
    timeline: Sequence[dict] | None = None,
    chunk: int = 150,
    recorded: Snapshot | None = None,
) -> RestoreResult:
    """Restore one router/switch of the open lab (a transports.LabTransport) to `target`.

    Same checks as `restore` (identity by device key, plan, dry run, imported confirmation,
    safety snapshot, verify), but the stale check and the change are ONE call per chunk:
    Op("ios_commands", guard=Guard(serial, expect=(("config", fnv1a32(raw config)),
    [("vlans", fnv1a32(vlan_text(table))) when the chunk has VLAN steps]))).
    The first chunk is guarded by the state we planned from; each later chunk by the
    ("config", ...) / ("vlans", ...) hashes the previous Op's read-back reports (the
    ios_commands contract with package E). If a read-back lacks one, the device is re-read
    and the plan from that read must equal exactly the remaining commands; otherwise
    something else changed in between, so it stops and reconciles (usually "partial").

    `recorded` (defect 7, optional): the latest state the timeline knows for this device (the
    change's `to` snapshot); when not given it is found in `timeline` (newest finished entry of
    this device with a `to`), so callers that only pass `timeline` get the check too. If the live device differs from it, the plan also takes back work
    the timeline never saw; an "unrecorded work" line (commands passed through redact_command)
    is added to `also` before anyone confirms. The plan and its hash are unchanged.
    """
    also = also_takes_back(also_reverts, timeline)
    key = device_key(target.identity)
    label = target.identity.hostname or target.identity.model
    if recorded is None and timeline:
        recorded = _recorded_from_timeline(store, target.identity, timeline)
    if not target.identity.serial:
        return RestoreResult("refused", None, (), None, None,
                             f"{label} has no serial number, so it can only come back with rewind", also=also)
    name, state, restarting = _read_ios(lab, key)
    why = _ios_unavailable(label, name, restarting,
                           f"{label} ({target.identity.model} {target.identity.serial}) isn't in the lab "
                           "(deleted or replaced), so it can only come back with rewind")
    if why or state is None:
        return RestoreResult("refused", None, (), None, None, why or "", also=also)
    use_vlans = state.vlans is not None and bool(target.vlans)

    def plan_from(st: DeviceState) -> RestorePlan:
        return plan(st.config_text, target.config_text,
                    st.vlans if use_vlans else None, target.vlans if use_vlans else None)

    p = plan_from(state)
    ph = plan_hash(commands=to_commands(p), base=p.base_hash)
    if recorded is not None and p.steps:
        also = also + _unrecorded_lines(state, recorded, label)
    if not p.steps:
        v = verify(state.config_text, state.vlans, target)
        return RestoreResult("nothing-to-do" if v.verified else "failed", p, (), v, None, v.detail,
                             plan_hash=ph, also=also)
    if dry_run:
        return RestoreResult("planned", p, (), None, None, f"{len(p.steps)} step(s) planned",
                             plan_hash=ph, also=also)
    if expected_plan_hash is not None and expected_plan_hash != ph:
        return RestoreResult("refused-stale", p, (), None, None, LAB_CHANGED, plan_hash=ph, also=also)
    if target.origin == "imported" and not confirm_imported:
        return RestoreResult("refused", p, (), None, None,
                             "this snapshot was imported, not read from the device; "
                             "review the plan and confirm to restore it", plan_hash=ph, also=also)

    before = _snapshot_of(state, f"{source}: before restore")
    store.save(before)                   # so the restore itself can be undone
    chunks = _chunks(p, chunk)
    sent: list[str] = []
    cfg_hash, vlan_hash = config_guard(state.config_text), _vlan_guard(state.vlans)
    last: OpResult | None = None
    drift = ""
    for i, (steps, cmds) in enumerate(chunks):
        needs_vlans = _has_vlan_step(steps)
        if i:
            rb = dict(last.readback)
            cfg, vl = rb.get("config"), rb.get("vlans")
            if cfg is None or (needs_vlans and vl is None and vlan_hash is not None):
                # No hash from the read-back: re-read, and only go on if nothing else changed.
                try:
                    _, now, _r = _read_ios(lab, key)
                except TransportError:
                    now = None
                remaining = [c for _, cs in chunks[i:] for c in cs]
                if now is None or to_commands(plan_from(now)) != remaining:
                    drift = f"{name} changed between steps, so the rest wasn't sent"
                    break
                cfg, vl = config_guard(now.config_text), _vlan_guard(now.vlans)
            cfg_hash, vlan_hash = cfg, (vl if vl is not None else vlan_hash)
        expect: list = [("config", cfg_hash)]
        if needs_vlans and vlan_hash is not None:
            expect.append(("vlans", vlan_hash))
        op = Op(_new_id(), "ios_commands", key, name, {"commands": [[m, c] for m, c in cmds]},
                Guard(serial=target.identity.serial, expect=tuple(expect)))
        last = _run(lab, op)
        sent.append(op.op_id)
        if last.outcome != "applied":
            break
    ids = tuple(sent)
    common = dict(plan_hash=ph, op_ids=ids, also=also)

    if last is not None and len(ids) == 1 and last.outcome in _NOTHING_DONE:
        detail = _nothing_done_detail(last, name)
        outcome = "refused-stale" if last.outcome == "refused-stale" else "not-applied"
        return RestoreResult(outcome, p, (), None, before.id, detail, **common)

    # Read back. Also how an unknown or interrupted run is resolved: never by re-sending.
    try:
        _, after, _r = _read_ios(lab, key)
        if after is None:
            raise TransportError(f"{name} wasn't in the read")
    except TransportError as exc:
        v = verify(None, None, target)
        return RestoreResult("failed", p, (), v, before.id,
                             f"could not read {name} back ({exc}); it may or may not have changed. "
                             f"A safety snapshot was kept ({before.id[:12]}).", **common)
    all_applied = not drift and last is not None and last.outcome == "applied" and len(ids) == len(chunks)
    v = verify(after.config_text, after.vlans, target)
    note = _after_note(store, _snapshot_of(after, f"{source}: after restore"))
    if v.verified:
        return RestoreResult("verified", p, (), v, before.id, v.detail + note, **common)
    if all_applied:
        return RestoreResult("failed", p, (), v, before.id, v.detail + note, **common)
    if state_digest(after.config_text, after.vlans or ()) == state_digest(state.config_text, state.vlans or ()):
        why = "Packet Tracer didn't answer" if last is not None and last.outcome == "unknown" else "it stopped"
        return RestoreResult("not-applied", p, (), v, before.id,
                             f"{why}, and {name} reads the same as before: the change didn't happen. "
                             "Run the command again." + note, **common)
    stop = drift or (last.detail if last is not None else "")
    return RestoreResult("partial", p, (), v, before.id,
                         f"only part of the restore happened{f' ({stop})' if stop else ''}; {v.detail}. "
                         f"A safety snapshot was kept ({before.id[:12]})." + note, **common)


# --- facts (PCs, servers, services) -------------------------------------------------------

def _tier(keys) -> str:
    return "full" if any(str(k).startswith("svc.") for k in keys) else "fast"


def _under(key: str, prefixes: Sequence[str]) -> bool:
    return any(key == p or key.startswith(p if p.endswith(".") else p + ".") for p in prefixes)


def _overlaps(a: str, b: str) -> bool:
    a, b = a.rstrip("."), b.rstrip(".")
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


def _in_scope(fs: Facts, keys: Sequence[str] | None) -> Facts:
    if keys is None:
        return tuple(fs)
    return tuple((k, v) for k, v in fs if _under(k, keys))


def _fact_step(c) -> str:
    label = fact_label(c.key)
    spec = factsmod.spec_for(c.key)
    if c.after is None:
        return f"remove {label}"
    if spec is None or spec.secret:
        return f"put back {label}"
    if c.before is None:
        return f"add {label} = {c.after}"
    return f"{label}: {c.before} -> {c.after}"


def _read_host(lab, key: str | None, name: str, tier: str):
    state: LabState = lab.read_lab(tier=tier)
    found, st = _find(state.hosts, key, name)
    if st is None and not state.complete:
        raise TransportError("part of the lab couldn't be read: " + "; ".join(state.errors))
    return found, st


def _cant(labels, also) -> ChangeResult:
    return ChangeResult("refused", "undo can't put back " + ", ".join(labels)
                        + "; use rewind to go back to a save point instead", also=also, cant_undo=tuple(labels))


def restore_facts(
    lab,
    device: str,
    target,
    store: SnapshotStore,
    *,
    key: str | None = None,
    keys: Sequence[str] | None = None,
    dry_run: bool = False,
    expected_plan_hash: str | None = None,
    also_reverts: Sequence = (),
    timeline: Sequence[dict] | None = None,
) -> ChangeResult:
    """Put a PC/laptop/server's settings back.

    `target` is either the recorded change(s) to take back (a tuple of facts.FactChange:
    undone with facts.inverse, and refused with "use rewind" if any key can't be undone,
    or "refused-stale" if the device no longer has the values the change left; DHCP-leased
    keys are exempt from that comparison), or the target Facts to reach (e.g. a snapshot's
    facts; restrict with `keys`, prefixes; without `keys` the whole device is in scope and
    read in the full tier). Any key in scope that couldn't be read -> "failed", nothing sent.
    The device is found by `key` (store.device_key) when given, else by name. Before any Op
    is sent, the device's current settings (volatile keys dropped) are saved to `store` as a
    safety snapshot (format 2) and its id is reported; a StoreError there stops the restore
    with nothing sent. Verified on a fresh read with facts.verify.
    """
    also = also_takes_back(also_reverts, timeline)
    if not target and keys is None:      # never "remove everything": an empty target is no request
        return ChangeResult("nothing-to-do", "no settings were given to put back", also=also)
    as_changes = bool(target) and all(isinstance(c, factsmod.FactChange) for c in target)
    if as_changes:
        scope_keys = [c.key for c in target]
    else:
        scope_keys = [k for k, _ in target] + list(keys or ())
    tier = "full" if (not as_changes and keys is None) else _tier(scope_keys)
    name, state = _read_host(lab, key, device, tier)
    if state is None:
        return ChangeResult("refused", f"{device} isn't in the lab any more, so it can only come back "
                            "with rewind", also=also)
    if not state.identity.serial:
        return ChangeResult("refused", f"{name} has no serial number, so it can only come back with rewind",
                            also=also)
    current = {k: v for k, v in state.facts}

    if as_changes:
        changes, cant = factsmod.inverse(tuple(target))
        if cant:
            return _cant([fact_label(k) for k in cant], also)
        unread = [c.key for c in changes if _under(c.key, state.unread)]
        if unread:
            return ChangeResult("failed", f"couldn't read {name}'s " + ", ".join(fact_label(k) for k in unread)
                                + " just now, so nothing was changed. Run the command again.", also=also)
        # Keys that change on their own now (DHCP-leased ip/mask/gateway/dns) carry no
        # recorded value to compare: the guard and the read-back check them instead.
        leased = factsmod.volatile_keys(tuple(state.facts))
        moved = [c.key for c in changes if c.key not in leased and current.get(c.key) != c.before]
        if moved:
            return ChangeResult("refused-stale", f"{name}'s " + ", ".join(fact_label(k) for k in moved)
                                + " changed again since then, so nothing was changed. Undo the later "
                                "change first, or use rewind.", also=also)
    else:
        # diff() skips unread prefixes silently: an unread section would look like "nothing to do".
        blind = [u for u in state.unread
                 if keys is None or any(_overlaps(k, u) for k in scope_keys)]
        if blind:
            return ChangeResult("failed", f"couldn't read all of {name}'s settings just now ("
                                + ", ".join(u.rstrip(".") for u in blind)
                                + "), so nothing was changed. Run the command again.", also=also)
        mine, goal = _in_scope(state.facts, keys), _in_scope(tuple(target), keys)
        # changes current -> goal, as "the inverse of goal -> current", so can't-undo keys are found
        changes, cant = factsmod.inverse(factsmod.diff(goal, mine, state.unread))
        if cant:
            return _cant([fact_label(k) for k in cant], also)

    steps = tuple(_fact_step(c) for c in changes)
    ph = plan_hash(fact_changes=changes, base=device_key(state.identity))
    if not changes:
        return ChangeResult("nothing-to-do", f"{name} already has those settings", plan_hash=ph, also=also)
    if dry_run:
        return ChangeResult("planned", f"{len(changes)} setting(s) to put back", steps, plan_hash=ph, also=also)
    if expected_plan_hash is not None and expected_plan_hash != ph:
        return ChangeResult("refused-stale", LAB_CHANGED, steps, plan_hash=ph, also=also)

    dkey = device_key(state.identity)
    volatile = factsmod.volatile_keys(tuple(state.facts))
    before = new_snapshot(state.config_text, state.vlans or (), state.identity, source="ciscopktrewind: before restore",
                          facts=tuple((k, v) for k, v in state.facts if k not in volatile))
    store.save(before)                   # so the restore itself can be undone
    ops = factsmod.to_ops(dkey, name, state.identity.serial, tuple(changes), tuple(state.facts))
    sent, results = _run_all(lab, ops)
    common = dict(steps=steps, op_ids=tuple(sent), plan_hash=ph, also=also, safety_snapshot_id=before.id)
    last = results[-1] if results else None
    if last is not None and len(results) == 1 and last.outcome in _NOTHING_DONE:
        outcome = "refused-stale" if last.outcome == "refused-stale" else "not-applied"
        return ChangeResult(outcome, _nothing_done_detail(last, name), **common)

    try:
        _, after = _read_host(lab, dkey, name, tier)
        if after is None:
            raise TransportError(f"{name} wasn't in the read")
    except TransportError as exc:
        return ChangeResult("failed", f"could not read {name} back ({exc}); it may or may not have changed",
                            **common)
    unread = tuple(fact_label(c.key) for c in changes if _under(c.key, after.unread))
    if unread:
        return ChangeResult("failed", f"couldn't read back {name}'s " + ", ".join(unread)
                            + ", so the result isn't checked", residual=unread, **common)
    bad = factsmod.verify(tuple(changes), tuple(after.facts))
    if not bad:
        return ChangeResult("checked", f"{name} is back (checked)", **common)
    residual = tuple(fact_label(k) for k in bad)
    if last is not None and last.outcome == "applied" and len(results) == len(ops):
        return ChangeResult("failed", f"{name} didn't take: " + ", ".join(residual) + " still different",
                            residual=residual, **common)
    now = {k: v for k, v in after.facts}
    if all(now.get(c.key) == c.before for c in changes):
        return ChangeResult("not-applied", f"{name} reads the same as before: the change didn't happen. "
                            "Run the command again.", residual=residual, **common)
    return ChangeResult("partial", "only part of it happened; still different: " + ", ".join(residual),
                        residual=residual, **common)


# --- topology (the canvas) -----------------------------------------------------------------
# No safety snapshot here by design: the caller's "before undo" save point covers the canvas.

def _read_topology(lab):
    return lab.read_lab(tier="fast").topology


def apply_topology(
    lab,
    change,
    *,
    dry_run: bool = False,
    expected_plan_hash: str | None = None,
    also_reverts: Sequence = (),
    timeline: Sequence[dict] | None = None,
    renumbered_notes: bool = False,
) -> ChangeResult:
    """Undo one canvas change (topology.TopoChange). Reads the canvas fresh, builds the Ops
    with topology.inverse_ops (a non-empty reason -> "refused"; no Ops and no reason ->
    "nothing-to-do", the canvas already matches), runs them, and checks a fresh read: the
    link is back with the same ends and type / it's gone / the device is gone / the name is
    back / the position matches / the power matches / the note or description is back."""
    also = also_takes_back(also_reverts, timeline)
    what = topomod.describe(change)
    current = _read_topology(lab)
    if current is None:
        return ChangeResult("failed", "couldn't read the canvas just now, so nothing was changed. "
                            "Run the command again.", also=also)
    if renumbered_notes:
        change = _resolve_note_id(change, current)
    ops, reason = topomod.inverse_ops(change, current)
    if reason:
        return ChangeResult("refused", reason, also=also)
    if not ops:
        return ChangeResult("nothing-to-do", f"already back: {what}", also=also)
    steps = (f"take back: {what}",)
    ph = plan_hash(topology_ops=ops)
    if dry_run:
        return ChangeResult("planned", f"{len(ops)} step(s) planned", steps, plan_hash=ph, also=also)
    if expected_plan_hash is not None and expected_plan_hash != ph:
        return ChangeResult("refused-stale", LAB_CHANGED, steps, plan_hash=ph, also=also)

    sent, results = _run_all(lab, ops)
    common = dict(steps=steps, op_ids=tuple(sent), plan_hash=ph, also=also)
    last = results[-1]
    name = ops[0].device_name or "the canvas"
    if len(results) == 1 and last.outcome in _NOTHING_DONE:
        outcome = "refused-stale" if last.outcome == "refused-stale" else "not-applied"
        return ChangeResult(outcome, _nothing_done_detail(last, name), **common)
    try:
        topo = _read_topology(lab)
        if topo is None:
            raise TransportError("the canvas wasn't read")
    except TransportError as exc:
        return ChangeResult("failed", f"could not read the canvas back ({exc}); it may or may not have changed",
                            **common)
    if topology_reached(change, topo):
        return ChangeResult("checked", f"took back: {what} (checked)", **common)
    if last.outcome == "applied" and len(results) == len(ops):
        return ChangeResult("failed", f"Packet Tracer didn't end up as expected for: {what}",
                            residual=(what,), **common)
    if topology_facet(change, topo) == topology_facet(change, current):
        return ChangeResult("not-applied", "the canvas reads the same as before: the change didn't happen. "
                            "Run the command again.", residual=(what,), **common)
    return ChangeResult("partial", f"only part of it happened for: {what}", residual=(what,), **common)


# --- redo ------------------------------------------------------------------------------------

_REVERSED_KIND = {"link-added": "link-removed", "link-removed": "link-added",
                  "device-added": "device-removed", "device-removed": "device-added",
                  "note-added": "note-removed", "note-removed": "note-added"}


def _resolve_note_id(change, current):
    """Redo of a note removal: the undo re-added the note and PT gave it a new id, so the
    reversed change (note-added, old id) is matched to the note now on the canvas by text
    (position breaks a tie). No match: unchanged (the note really is gone)."""
    after = change.after
    if change.kind != "note-added" or any(n.id == after.get("id") for n in current.notes):
        return change
    same = [n for n in current.notes if n.text == after.get("text")]
    if not same:
        return change
    def dist(n):
        return abs(n.x - float(after.get("x", 0))) + abs(n.y - float(after.get("y", 0)))
    best = min(same, key=dist)
    return topomod.TopoChange(change.kind, change.device_key, dict(change.before),
                              {**after, "id": best.id})


def reversed_change(change):
    """The TopoChange that goes the other way (redo = undo of the reversed change)."""
    return topomod.TopoChange(_REVERSED_KIND.get(change.kind, change.kind), change.device_key,
                              dict(change.after), dict(change.before))


def redo(
    lab,
    entry: dict,
    store: SnapshotStore,
    *,
    dry_run: bool = False,
    expected_plan_hash: str | None = None,
    confirm_imported: bool = False,
    also_reverts: Sequence = (),
    timeline: Sequence[dict] | None = None,
):
    """Re-apply a change an undo took back: `entry` is the timeline "change" entry (scope,
    device, key, from, to, keys, op). Same guards as undo. Returns RestoreResult (ios) or
    ChangeResult (facts, topology).

    - ios: restore_ios to the snapshot `to`;
    - facts: restore_facts to the `to` snapshot's facts, scoped to the entry's `keys`;
    - topology: apply_topology of the reversed change (an added device can't be re-created:
      refused by topology.inverse_ops, "rewind only")."""
    scope = entry.get("scope", "ios")
    kw = dict(dry_run=dry_run, expected_plan_hash=expected_plan_hash, also_reverts=also_reverts, timeline=timeline)
    if scope == "topology":
        return apply_topology(lab, reversed_change(topomod.TopoChange(**entry["op"])),
                              renumbered_notes=True, **kw)
    key = entry.get("key")
    device = entry.get("device", "the device")
    if scope == "facts":
        name, dev = _read_host(lab, key, device, "full")
        if dev is None:
            return ChangeResult("refused", f"{device} isn't in the lab any more, so it can only come back "
                                "with rewind")
        snap = store.load(dev.identity, entry["to"])
        return restore_facts(lab, name, tuple(snap.facts), store, key=key,
                             keys=tuple(entry["keys"]) if entry.get("keys") else None, **kw)
    name, dev, restarting = _read_ios(lab, key)
    why = _ios_unavailable(device, name, restarting,
                           f"{device} isn't in the lab any more, so it can only come back with rewind")
    if why or dev is None:
        return RestoreResult("refused", None, (), None, None, why or "")
    snap = store.load(dev.identity, entry["to"])
    return restore_ios(lab, snap, store, confirm_imported=confirm_imported, source="ciscopktrewind redo", **kw)
