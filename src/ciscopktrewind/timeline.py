"""The lab timeline: what happened, in order, and what undo/redo/rewind may act on
(0.3, package F). Entries are dicts appended by store.append_timeline. Old 0.1/0.2
entries stay valid; every reader here accepts them.

Entry kinds (fields beyond at/kind/device/key/summary):
  baseline   to                                   first state seen of a device
  change     scope ("ios"|"facts"|"topology"), from, to (snapshot ids; topology: topo ids),
             keys (facts keys touched; facts scope), via ("cli"|"outside"|"reload"|"unknown"|"ours"),
             typed (redacted commands), op (topology: TopoChange as dict), ours (0.2 legacy)
  intent     op_id, action ("undo"|"redo"|"rewind"|"remove-device"), targets (entry numbers), plan_hash
  undo       undoes, to, result ("checked"|outcome), op_id
  redo       redoes (an undo entry number), result, op_id
  rewind     to (save point name), result, op_id
  undo/redo/rewind may carry `keys`: the device keys the op was expected to change (the
             watcher files their changes as ours for a short while after the op ends)
  abandoned  op_id, reason: an intent that will never finish (written when a dead op is
             reconciled). Closes the intent; its targets are ignored.
  savepoint  name, label, reason; may carry the manifest's `devices` (name -> snapshot id),
             `facts_ids` and `topo_id`: a change whose state is in the save point stays in
             the lab when it's rewound to, even if it was recorded after the save point
  gap        seconds, why ("no-answer"|"asleep"|"not-watching"|"stall"), console_intact
  unwatched  device, from, to: state changed while nothing was watching
  reload, startup, added, removed, cable   (0.2, kept)

Everything here is decided by REPLAYING the timeline from the start, so rewinding to a
save point taken before (or after) another rewind gives the right answer (defect 12),
and an undo that didn't finish ("result" other than "checked") changes nothing (defect 6).
An entry without "result" is a 0.1/0.2 entry: those were only written on success.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass


@dataclass(frozen=True)
class Choice:
    number: int                      # 1-based position in the timeline, as `history` shows it
    entry: dict
    also_reverts: tuple[int, ...]    # later open entries that must come back too (same device, overlapping keys)


class NothingToDo(Exception):
    """Plain-words reason in str(exc)."""


_EFFECTS = ("change", "unwatched")
_LEGACY_EFFECTS = ("added", "removed", "cable")       # 0.2: not undoable, but a rewind takes them back
_DEVICE_KINDS = ("baseline", "change", "unwatched", "reload", "startup", "added", "removed")


def _ok(entry: dict) -> bool:
    """Did this undo/redo/rewind finish? 0.1/0.2 entries carry no result: they did."""
    return entry.get("result", "checked") == "checked"


def _is_ours(entry: dict) -> bool:
    return bool(entry.get("ours")) or entry.get("via") == "ours"


@dataclass
class _Replay:
    live: set[int]
    gone: dict[int, str]            # number -> "undone" | "rewound" (why it isn't live)
    undo_targets: dict[int, tuple[int, ...]]   # undo entry number -> change numbers it took back
    redone: set[int]                # undo entry numbers a checked redo reversed
    rewinds: list[int]              # numbers of rewinds that took effect
    group: dict[int, int]           # undo entry number -> first undo entry of the same operation


def _replay(timeline: list[dict]) -> _Replay:
    live: set[int] = set()
    gone: dict[int, str] = {}
    at_point: dict[str, tuple[set[int], dict[int, str]]] = {}
    intents: dict[str, tuple[int, ...]] = {}
    undo_targets: dict[int, tuple[int, ...]] = {}
    redone: set[int] = set()
    rewinds: list[int] = []
    group: dict[int, int] = {}
    for n, e in enumerate(timeline, 1):
        kind = e.get("kind")
        if kind in _EFFECTS + _LEGACY_EFFECTS and not _is_ours(e):
            live.add(n)
            gone.pop(n, None)
        elif kind == "intent":
            if isinstance(e.get("op_id"), str):
                intents[e["op_id"]] = tuple(t for t in e.get("targets") or () if isinstance(t, int))
        elif kind == "abandoned":
            intents.pop(e.get("op_id"), None)
        elif kind == "savepoint":
            at_point[str(e.get("name"))] = (set(live), dict(gone), _point_ids(e))
        elif kind == "undo" and _ok(e):
            targets = set(intents.get(e.get("op_id"), ())) if e.get("op_id") else set()
            if isinstance(e.get("undoes"), int):
                targets.add(e["undoes"])
            undo_targets[n] = tuple(sorted(targets))
            prev = timeline[n - 2] if n >= 2 else {}
            if (not e.get("op_id") and (n - 1) in undo_targets and not prev.get("op_id")
                    and _same_device(prev, e) and prev.get("to") == e.get("to") and prev.get("at") == e.get("at")):
                group[n] = group[n - 1]            # 0.2 wrote one undo entry per change it took back
            else:
                group[n] = n
            for t in targets:
                if t in live:
                    live.discard(t)
                    gone[t] = "undone"
        elif kind == "redo" and _ok(e):
            u = e.get("redoes")
            if isinstance(u, int) and u in undo_targets:
                for m in [m for m in undo_targets if group[m] == group[u]]:
                    redone.add(m)
                    for t in undo_targets[m]:
                        live.add(t)
                        gone.pop(t, None)
        elif kind == "rewind" and _ok(e):
            point = at_point.get(str(e.get("to")))
            if point is None:
                continue                            # unknown save point: can't tell; leave as is
            rewinds.append(n)
            before = set(live)
            live = set(point[0])
            gone = dict(point[1])
            lost: list[int] = []
            for t in sorted(before - live):
                et = timeline[t - 1]
                # Recorded late but applied before the save point: its state is in the point
                # AND it is the first thing on its device since (an earlier rewound change on
                # the same device that started from this state means it came after the save point,
                # e.g. a change back to A).
                if et.get("to") and et["to"] in point[2] and not any(
                        _scope(timeline[o - 1]) == _scope(et) and _same_device(timeline[o - 1], et)
                        and timeline[o - 1].get("from") == et["to"]
                        for o in lost):
                    live.add(t)
                    gone.pop(t, None)
                else:
                    gone[t] = "rewound"
                    lost.append(t)
    return _Replay(live, gone, undo_targets, redone, rewinds, group)


def _point_ids(e: dict) -> frozenset:
    ids: set = set()
    for field in ("devices", "facts_ids"):
        v = e.get(field)
        vals = v.values() if isinstance(v, dict) else v if isinstance(v, (list, tuple)) else ()
        ids.update(x for x in vals if isinstance(x, str))
    if isinstance(e.get("topo_id"), str):
        ids.add(e["topo_id"])
    return frozenset(ids)


def live(timeline: list[dict]) -> set[int]:
    """Numbers of change entries whose effect is currently in the lab, by replaying the
    timeline (undo, redo, rewind, rewind of a rewind). Failed undos don't count as undone.
    "unwatched" entries are included too: they are effects an undo would also take back."""
    return {n for n in _replay(timeline).live if timeline[n - 1].get("kind") in _EFFECTS}


def _is_move(entry: dict) -> bool:
    op = entry.get("op")
    return isinstance(op, dict) and op.get("kind") == "device-moved"


def undoable(timeline: list[dict], include_moves: bool = False) -> list[int]:
    """Numbers (1-based) of changes a person made that are still in the lab and can be
    undone one by one. Moves only with `include_moves` (a bare `undo` skips them)."""
    lv = live(timeline)
    return [n for n in sorted(lv)
            if timeline[n - 1].get("kind") == "change" and timeline[n - 1].get("from")
            and (include_moves or not _is_move(timeline[n - 1]))]


def rewound(timeline: list[dict]) -> set[int]:
    """Numbers of entries a rewind took back (and nothing has brought back since)."""
    return {n for n, why in _replay(timeline).gone.items() if why == "rewound"}


def open_intents(timeline: list[dict]) -> list[int]:
    """Numbers of intents with no undo/redo/rewind entry carrying their op_id: an operation
    that started and never reported back (PT or the process may have died mid-way)."""
    closed = {e.get("op_id") for e in timeline
              if e.get("kind") in ("undo", "redo", "rewind", "abandoned") and e.get("op_id")}
    return [n for n, e in enumerate(timeline, 1)
            if e.get("kind") == "intent" and e.get("op_id") and e["op_id"] not in closed]


# --- choosing ------------------------------------------------------------------------


def _same_device(a: dict, b: dict) -> bool:
    if a.get("key") and b.get("key"):
        return a["key"] == b["key"]
    return a.get("device") is not None and a.get("device") == b.get("device")


def _scope(e: dict) -> str:
    return e.get("scope") or "ios"


def _topo_touch(e: dict) -> tuple[set, set]:
    """(device keys, (key, port) ends) a topology change touches."""
    op = e.get("op") if isinstance(e.get("op"), dict) else {}
    keys, ends = set(), set()
    if op.get("device_key"):
        keys.add(op["device_key"])
    if e.get("key"):
        keys.add(e["key"])
    for side in ("before", "after"):
        d = op.get(side) if isinstance(op.get(side), dict) else {}
        if d.get("id") is not None and not op.get("device_key"):
            keys.add(("note", str(d["id"])))
        for k, p in (("a_key", "a_port"), ("b_key", "b_port")):
            if d.get(k):
                keys.add(d[k])
                if d.get(p):
                    ends.add((d[k], d[p]))
    return keys, ends


def _overlaps(picked: dict, later: dict) -> bool:
    """Would undoing `picked` also take `later` back?"""
    ps, ls = _scope(picked), _scope(later)
    op = picked.get("op") if isinstance(picked.get("op"), dict) else {}
    if ps == "topology" and op.get("kind") in ("device-added", "device-removed"):
        dk = op.get("device_key") or picked.get("key")       # the device itself: every scope goes
        return bool(dk) and (later.get("key") == dk or (ls == "topology" and dk in _topo_touch(later)[0]))
    if ps == "topology" or ls == "topology":
        if ps != ls:
            return False
        pk, pe = _topo_touch(picked)
        lk, le = _topo_touch(later)
        if pe and le:
            return bool(pe & le)
        return bool(pk & lk)
    if not _same_device(picked, later):
        return False
    if ps == "facts" and later.get("kind") == "unwatched" and ls == "facts":
        a, b = set(picked.get("keys") or ()), set(later.get("keys") or ())
        return bool(a & b)         # a facts undo only inverts its own keys; keyless = not touched
    if ps == "facts" and later.get("kind") == "change" and ls == "facts":
        a, b = set(picked.get("keys") or ()), set(later.get("keys") or ())
        return not a or not b or bool(a & b)
    return True                                      # ios, or an unwatched entry on the device


def _known_names(timeline: list[dict]) -> list[str]:
    seen: dict[str, None] = {}
    for e in timeline:
        d = e.get("device")
        if e.get("kind") in _DEVICE_KINDS and isinstance(d, str) and d and d != "lab":
            seen[d] = None
        op = e.get("op")
        if isinstance(op, dict):
            for side in ("before", "after"):
                s = op.get(side)
                if isinstance(s, dict) and isinstance(s.get("name"), str):
                    seen[s["name"]] = None
    return list(seen)


def _why(entry: dict, reason: str | None) -> str:
    if reason == "rewound":
        return "a rewind already took it back"
    kind = entry.get("kind")
    if kind in ("added", "removed", "cable"):
        return "it's covered by save points; use rewind"
    if _is_ours(entry):
        return "it was made by ciscopktrewind itself"
    if kind in ("reload", "startup"):
        kept = entry.get("from")
        return ("it's an event, not a change" + (f"; the config it replaced is kept as {kept[:8]}: "
                f"ciscopktrewind pt restore {entry.get('device')} --to {kept[:8]}" if kept else ""))
    if kind == "baseline":
        return "it's a starting point, not a change"
    if kind == "unwatched":
        return "it happened while nothing was watching; use rewind"
    if kind == "gap":
        return "it's a gap in watching, not a change"
    if kind in ("intent", "undo", "redo", "rewind", "savepoint"):
        return "it's a record of what ciscopktrewind did, not a change"
    if kind == "change" and not entry.get("from"):
        return "its earlier state wasn't saved; use rewind"
    return "it was already undone"


def choose_undo(timeline: list[dict], target: str | None = None) -> Choice:
    """target None = latest undoable (moves skipped); a device name (case-insensitive) = its
    latest; a number = that entry. Raises NothingToDo with a reason (incl. "did you mean")."""
    r = _replay(timeline)
    plain = undoable(timeline)
    if target is None:
        pick = plain[-1] if plain else None
        if pick is None:
            raise NothingToDo("nothing to undo")
    elif target.strip().isdigit():
        n = int(target)
        if not 1 <= n <= len(timeline):
            raise NothingToDo(f"there's no change {n}")
        if n not in undoable(timeline, include_moves=True):
            raise NothingToDo(f"change {n} can't be undone ({_why(timeline[n - 1], r.gone.get(n))})")
        pick = n
    else:
        want = target.strip().lower()
        names = _known_names(timeline)
        exact = [nm for nm in names if nm.lower() == want]
        if not exact:
            close = difflib.get_close_matches(target, names, n=1, cutoff=0.6) or \
                difflib.get_close_matches(want, [nm.lower() for nm in names], n=1, cutoff=0.6)
            if close:
                hint = next((nm for nm in names if nm.lower() == close[0].lower()), close[0])
                raise NothingToDo(f"No device named {target}. Did you mean {hint}?")
            raise NothingToDo(f"nothing to undo for {target}")
        latest: dict[str, str] = {}
        ever: set[str] = set()
        for e in timeline:
            if e.get("key") and isinstance(e.get("device"), str) and e["device"] != "lab" \
                    and e.get("kind") in _DEVICE_KINDS:
                latest[e["key"]] = e["device"].lower()
                if e["device"].lower() == want:
                    ever.add(e["key"])
        keys = {k for k, nm in latest.items() if nm == want} or ever
        if len(keys) > 1:
            raise NothingToDo(f"Two devices are named {exact[0]}; use the number from history")
        mine = [n for n in plain
                if (timeline[n - 1].get("key") in keys if timeline[n - 1].get("key")
                    else str(timeline[n - 1].get("device", "")).lower() == want)]
        if not mine:
            raise NothingToDo(f"nothing to undo for {exact[0]}")
        pick = mine[-1]
    entry = timeline[pick - 1]
    later = tuple(n for n in sorted(r.live) if n > pick and timeline[n - 1].get("kind") in _EFFECTS
                  and _overlaps(entry, timeline[n - 1]))
    return Choice(pick, entry, later)


def choose_redo(timeline: list[dict]) -> Choice:
    """The latest checked undo whose change hasn't been redone or superseded.

    Superseded: a later change on the same device (that the redo would overwrite) or a
    rewind after the undo. `also_reverts` holds the other undo entries of the same
    operation (same op_id; for 0.2, adjacent entries with the same device, `to` and `at`),
    which the redo brings back together."""
    r = _replay(timeline)
    for u in sorted(r.undo_targets, reverse=True):
        members = [m for m in r.undo_targets if r.group[m] == r.group[u]]   # 0.2: one entry per change
        targets = tuple(t for m in members for t in r.undo_targets[m])
        if any(m in r.redone for m in members) or not targets or any(t in r.live for t in targets):
            continue
        if any(rw > u for rw in r.rewinds):
            continue
        undo = timeline[u - 1]
        changed = [timeline[t - 1] for t in targets]
        if any(n > u and timeline[n - 1].get("kind") in _EFFECTS and any(_overlaps(c, timeline[n - 1]) for c in changed)
               for n in r.live):
            continue
        op = undo.get("op_id")
        siblings = tuple(sorted({n for n in r.undo_targets if n != u and n not in r.redone and (
            n in members or (op and timeline[n - 1].get("op_id") == op))}))
        return Choice(u, undo, siblings)
    raise NothingToDo("nothing to redo")
