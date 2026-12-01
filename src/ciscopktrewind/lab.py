"""The whole lab: watch every device, keep one timeline, choose what `undo` reverses.

Pure logic over a store and LabState reads; no Packet Tracer calls here, so it's
tested offline. Routers and switches get precise per-change snapshots (the proven
IOS engine). Other devices and cables are noted on the timeline and covered by
whole-lab save points until precise undo for them lands (plan-all-in-one.md).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from .plan import diff_is_empty, plan
from .redact import redact
from .store import SnapshotStore, device_key, new_snapshot
from .transports import DeviceState, LabState

Clock = Callable[[], str]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_time(stamp: str) -> str:
    """'2026-12-01T10:14:30Z' -> '18:14:30' in the computer's own time zone."""
    try:
        return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone().strftime("%H:%M:%S")
    except ValueError:
        return stamp


def describe_change(before: DeviceState, after: DeviceState) -> str:
    """What changed, in one line, from the commands that would make `before` into `after`."""
    use_vlans = before.vlans is not None and after.vlans is not None
    steps = plan(before.config_text, after.config_text,
                 before.vlans if use_vlans else None, after.vlans if use_vlans else None).steps
    if not steps:
        return "VLAN table changed"
    first = steps[0]
    where = " > ".join(first.parent)
    text = redact(first.line).replace("\n", " / ")
    more = f" (+{len(steps) - 1} more)" if len(steps) > 1 else ""
    return f"{(where + ': ') if where else ''}{text}{more}"


@dataclass
class _Seen:
    key: str
    state: DeviceState
    snapshot_id: str


class Watcher:
    """Call `poll(lab)` with each fresh read; it saves and records, and returns lines to print."""

    def __init__(self, store: SnapshotStore, lab_id: str, clock: Clock = utc_now):
        self.store, self.lab_id, self.clock = store, lab_id, clock
        self.seen: dict[str, _Seen] = {}
        self.others: set[tuple[str, str, str]] | None = None
        self.links: set[tuple] | None = None

    def poll(self, lab: LabState) -> list[str]:
        now = self.clock()
        lines: list[str] = []
        first_poll = self.others is None
        current = {name: state for name, state in lab.devices}
        for name, state in lab.devices:
            snap = new_snapshot(state.config_text, state.vlans or (), state.identity, source="ciscopktrewind start",
                                taken_at=now)
            prev = self.seen.get(name)
            if prev is not None and prev.snapshot_id == snap.id:
                continue
            self.store.save(snap)
            key = device_key(state.identity)
            if prev is None:
                self._record(now, "baseline", name, key, None, snap.id, "starting point")
                if not first_poll:
                    lines.append(f"{local_time(now)} {name}: new device, starting point saved")
            else:
                summary = describe_change(prev.state, state)
                ours = self._is_our_undo(name, snap.id, state)
                self._record(now, "change", name, key, prev.snapshot_id, snap.id,
                             "ciscopktrewind undo" if ours else summary, ours=ours)
                if not ours:
                    lines.append(f"{local_time(now)} {name}: {summary}")
            self.seen[name] = _Seen(key, state, snap.id)
        for name in [n for n in self.seen if n not in current]:
            self._record(now, "removed", name, self.seen[name].key, self.seen[name].snapshot_id, None,
                         "device removed (only a save point can bring it back)")
            lines.append(f"{local_time(now)} {name}: removed from the lab")
            del self.seen[name]
        lines += self._others_and_cables(now, lab, first_poll)
        if first_poll:
            ios = ", ".join(n for n, _ in lab.devices) or "none"
            rest = ", ".join(o[0] for o in lab.others)
            lines.insert(0, f"Watching {len(lab.devices) + len(lab.others)} devices. "
                            f"Every change on {ios} can be undone one by one"
                            + (f"; {rest} and the cabling are covered by save points." if rest else "."))
        return lines

    def _others_and_cables(self, now: str, lab: LabState, first_poll: bool) -> list[str]:
        lines = []
        others, links = set(lab.others), {tuple(sorted([l[:2], l[2:4]])) + (l[4],) for l in lab.links}
        if not first_poll:
            for o in sorted(others - self.others):
                self._record(now, "added", o[0], None, None, None, f"{o[1]} added")
                lines.append(f"{local_time(now)} {o[0]}: added to the lab")
            for o in sorted(self.others - others):
                self._record(now, "removed", o[0], None, None, None, f"{o[1]} removed")
                lines.append(f"{local_time(now)} {o[0]}: removed from the lab")
            for l in sorted(links - self.links):
                lines.append(self._cable(now, l, "plugged in"))
            for l in sorted(self.links - links):
                lines.append(self._cable(now, l, "unplugged"))
        self.others, self.links = others, links
        return lines

    def _cable(self, now: str, link: tuple, what: str) -> str:
        (a, pa), (b, pb) = link[0], link[1]
        text = f"cable {a} {pa} - {b} {pb} {what}"
        self._record(now, "cable", f"{a}-{b}", None, None, None, text)
        return f"{local_time(now)} {text}"

    def _is_our_undo(self, name: str, snapshot_id: str, state: DeviceState) -> bool:
        """True when this state is where our latest undo on the device put it. PT may
        reorder lines after a restore, so "same configuration" counts, not just same text."""
        for e in reversed(self.store.timeline(self.lab_id)[-50:]):
            if e.get("device") == name and e.get("kind") in ("undo", "change"):
                if e.get("kind") != "undo":            # a newer change came after our undo
                    return False
                if e.get("to") == snapshot_id:
                    return True
                try:
                    target = self.store.load(state.identity, e["to"])
                except Exception:                      # noqa: BLE001 - unknown target: not ours
                    return False
                return diff_is_empty(state.config_text, target.config_text)
        return False

    def _record(self, at, kind, device, key, before, after, summary, ours=False) -> None:
        self.store.append_timeline(self.lab_id, {
            "at": at, "kind": kind, "device": device, "key": key, "from": before, "to": after,
            "summary": summary, "ours": ours})


# --- choosing what undo reverses ----------------------------------------------------


@dataclass(frozen=True)
class UndoChoice:
    number: int                 # position in the timeline, as `history` shows it
    entry: dict
    also_reverts: tuple[int, ...]   # later changes on the same device that come back too


class NothingToUndo(Exception):
    pass


def rewound(timeline: list[dict]) -> set[int]:
    """Numbers of entries a rewind took back: everything between the save point it
    went to and the rewind itself."""
    out: set[int] = set()
    for r, e in enumerate(timeline, 1):
        if e.get("kind") != "rewind":
            continue
        start = next((n for n, x in enumerate(timeline, 1) if n < r and x.get("kind") == "savepoint"
                      and x.get("name") == e.get("to")), None)
        if start is not None:
            out.update(range(start + 1, r))
    return out


def undoable(timeline: list[dict]) -> list[int]:
    """Numbers (1-based) of changes a person made that haven't been undone or rewound."""
    undone = {e.get("undoes") for e in timeline if e.get("kind") == "undo"} | rewound(timeline)
    return [n for n, e in enumerate(timeline, 1)
            if e.get("kind") == "change" and not e.get("ours") and n not in undone and e.get("from")]


def choose_undo(timeline: list[dict], target: str | None = None) -> UndoChoice:
    """`target` None = the latest change in the lab; a device name = its latest change;
    a number = that change."""
    open_ = undoable(timeline)
    if target is None:
        pick = open_[-1] if open_ else None
    elif target.isdigit():
        pick = int(target) if int(target) in open_ else None
        if pick is None and 1 <= int(target) <= len(timeline):
            why = ("a rewind already took it back" if int(target) in rewound(timeline)
                   else _why(timeline[int(target) - 1]))
            raise NothingToUndo(f"change {target} can't be undone ({why})")
    else:
        mine = [n for n in open_ if timeline[n - 1].get("device") == target]
        pick = mine[-1] if mine else None
    if pick is None:
        raise NothingToUndo("nothing to undo" + (f" for {target}" if target and not target.isdigit() else ""))
    entry = timeline[pick - 1]
    later = tuple(n for n in open_ if n > pick and timeline[n - 1].get("device") == entry.get("device"))
    return UndoChoice(pick, entry, later)


def _why(entry: dict) -> str:
    if entry.get("kind") in ("added", "removed", "cable"):
        return "it's covered by save points; use rewind"
    if entry.get("ours"):
        return "it was made by ciscopktrewind itself"
    if entry.get("kind") == "baseline":
        return "it's a starting point, not a change"
    return "it was already undone"
