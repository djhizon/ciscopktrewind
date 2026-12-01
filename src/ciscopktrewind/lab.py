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

from .console import ConsoleTracker, LogEntry
from .normalize import config_digest
from .plan import diff_is_empty, plan
from .redact import redact
from .store import SnapshotStore, StoreError, device_key, new_snapshot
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


def _config_commands(cmds: list[LogEntry]) -> list[str]:
    """The typed commands that can change a config (redacted already)."""
    out = []
    for c in cmds:
        words = c.text.lower().split()
        if not words:
            continue
        if c.mode.startswith("config") and words[0] not in ("exit", "end") and words[0] != "do":
            out.append(c.text)
        elif not c.mode and len(words[0]) >= 3 and "copy".startswith(words[0]):
            out.append(c.text)
    return out


def _startup_command(cmds: list[LogEntry]) -> str | None:
    """A typed command that changes startup-config or reloads (so we check right away)."""
    for c in cmds:
        w = (c.text.lower().split() or [""])[0]
        if c.mode.startswith("config") and w == "do":
            w = (c.text.lower().split()[1:] or [""])[0]
        if len(w) >= 2 and ("write".startswith(w) or "copy".startswith(w) or "erase".startswith(w)
                            or "reload".startswith(w)):
            return c.text
    return None


def _quoted(cmds: list[str]) -> str:
    shown = ", ".join(f'"{c}"' for c in cmds[-3:])
    return shown + (f" (+{len(cmds) - 3} earlier)" if len(cmds) > 3 else "")


class Watcher:
    """Call `poll(lab)` with each fresh read; it saves and records, and returns lines to print.

    With `log=True` it also keeps the CLI session log (console.py) and names the typed
    commands behind each change. Startup-config and reloads are tracked either way.
    """

    STARTUP_EVERY = 5                      # polls between startup-config checks

    def __init__(self, store: SnapshotStore, lab_id: str, clock: Clock = utc_now, log: bool = False):
        self.store, self.lab_id, self.clock, self.log = store, lab_id, clock, log
        self.seen: dict[str, _Seen] = {}
        self.others: set[tuple[str, str, str]] | None = None
        self.links: set[tuple] | None = None
        self.trackers: dict[str, ConsoleTracker] = {}
        self.cursors: dict = store.console_cursor(lab_id) if log else {}
        self.log_failed = False
        self.polls = 0
        self.uptime: dict[str, int] = {}
        self.restarting: set[str] = set()
        self.after_reload: set[str] = set()
        self.startup: dict[str, tuple[str | None, str | None]] = {}   # name -> (digest, text)
        self.want_startup: set[str] = set()
        self.save_cmd: dict[str, str] = {}

    def startup_wanted(self) -> bool | tuple[str, ...]:
        """Which startup-configs the next read should include."""
        if self.polls % self.STARTUP_EVERY == 0:
            return True
        return tuple(sorted(self.want_startup))

    def poll(self, lab: LabState) -> list[str]:
        now = self.clock()
        lines: list[str] = []
        first_poll = self.others is None
        self.polls += 1
        current = {name: state for name, state in lab.devices}
        consoles = dict(lab.consoles)
        self.gapped: set[str] = set()
        typed = self._read_consoles(now, lab, current, lines) if self.log else {}
        lines += self._reloads(now, lab, current, consoles)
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
                extra, why = {}, ""
                if ours:
                    pass
                elif name in self.after_reload:
                    extra, why = {"via": "reload"}, " (loaded from startup-config by the reload)"
                elif self.log and name in typed:
                    cmds = _config_commands(typed[name])
                    if cmds:
                        extra, why = {"via": "cli", "typed": cmds[-20:]}, f" (you typed {_quoted(cmds)})"
                    elif name in self.gapped:     # what was typed may be in the lost text
                        extra, why = {"via": "unknown"}, " (cause unknown: some CLI text was lost)"
                    else:
                        extra, why = {"via": "outside"}, " (changed outside the CLI tab)"
                self._record(now, "change", name, key, prev.snapshot_id, snap.id,
                             "ciscopktrewind undo" if ours else summary, ours=ours, **extra)
                if not ours:
                    lines.append(f"{local_time(now)} {name}: {summary}{why}")
            self.seen[name] = _Seen(key, state, snap.id)
        self.after_reload -= set(current)          # back up: later changes are typed again
        lines += self._startups(now, current, consoles)
        for name in [n for n in self.seen if n not in current and n not in lab.restarting]:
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

    # -- console log -------------------------------------------------------------

    def _read_consoles(self, now: str, lab: LabState, current: dict, lines: list[str]) -> dict:
        """Feed each console read to its tracker; store the (redacted) entries. Returns the
        commands typed since the last read, per device. Never stops the watch."""
        typed: dict[str, list[LogEntry]] = {}
        rows: list[dict] = []
        for name, con in lab.consoles:
            host = current[name].identity.hostname if name in current else name
            tracker = self.trackers.get(name)
            if tracker is None:
                tracker = self.trackers[name] = ConsoleTracker(host, self.cursors.get(name))
            entries = tracker.feed(con.output, host, now)
            rows += [e.to_json(name) for e in entries]
            typed[name] = [e for e in entries if e.kind == "cmd" and not e.earlier]
            if any(e.kind == "gap" for e in entries):
                self.gapped.add(name)
            cmd = _startup_command(typed[name])
            if cmd:
                self.want_startup.add(name)
                self.save_cmd[name] = cmd
        if rows:
            try:
                self.store.append_console(self.lab_id, rows)
                self.cursors = {n: c for n, t in self.trackers.items() if (c := t.cursor())}
                self.store.save_console_cursor(self.lab_id, self.cursors)
            except (StoreError, OSError) as exc:
                if not self.log_failed:
                    lines.append(f"Can't write the CLI log ({exc}); still watching and saving changes.")
                self.log_failed = True
        return typed

    # -- reloads and startup-config -------------------------------------------------

    def _reloads(self, now: str, lab: LabState, current: dict, consoles: dict) -> list[str]:
        lines = []
        for name, con in consoles.items():
            up, before = con.uptime_ms, self.uptime.get(name)
            dropped = up is not None and before is not None and up < before
            if up is not None:
                self.uptime[name] = up
            booting = name in lab.restarting
            if (booting or dropped) and name not in self.restarting and name in self.seen:
                seen = self.seen[name]
                saved = self.startup.get(name, (None, None))[0]
                lost = saved is not None and saved != config_digest(seen.state.config_text)
                text = ("reloaded; changes not saved with write memory are gone from the device, "
                        f"but kept here as {seen.snapshot_id[:8]} (undo can bring them back)" if lost
                        else "reloaded")
                self._record(now, "reload", name, seen.key, seen.snapshot_id, None, text, lost=lost)
                lines.append(f"{local_time(now)} {name}: {text}")
                self.after_reload.add(name)
                self.want_startup.add(name)
            if booting:
                self.restarting.add(name)
            else:
                self.restarting.discard(name)
        return lines

    def _startups(self, now: str, current: dict, consoles: dict) -> list[str]:
        lines = []
        for name, con in consoles.items():
            if con.startup is None or name not in current:
                continue
            self.want_startup.discard(name)
            present = "hostname" in con.startup and "not present" not in con.startup[:200]
            digest, text = (config_digest(con.startup), con.startup) if present else (None, None)
            prev = self.startup.get(name)
            self.startup[name] = (digest, text)
            if prev is None or prev[0] == digest:
                continue
            state = current[name]
            kept = ""
            if prev[1] is not None:                   # keep the one that was replaced
                snap = new_snapshot(prev[1], (), state.identity, source="startup-config", taken_at=now)
                self.store.save(snap)
                kept = snap.id
            cause = self.save_cmd.pop(name, None)
            what = ("startup-config erased" if digest is None else
                    "startup-config overwritten" if prev[0] is not None else "startup-config saved")
            text = what + (f' (you typed "{cause}")' if cause else "")
            text += f"; the previous one is kept as {kept[:8]}" if kept else ""
            self._record(now, "startup", name, device_key(state.identity), kept or None, None, text)
            lines.append(f"{local_time(now)} {name}: {text}")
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

    def _record(self, at, kind, device, key, before, after, summary, ours=False, **extra) -> None:
        self.store.append_timeline(self.lab_id, {
            "at": at, "kind": kind, "device": device, "key": key, "from": before, "to": after,
            "summary": summary, "ours": ours, **extra})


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
    if entry.get("kind") in ("reload", "startup"):
        kept = entry.get("from")
        return ("it's an event, not a change" + (f"; the config it replaced is kept as {kept[:8]}: "
                f"ciscopktrewind pt restore {entry.get('device')} --to {kept[:8]}" if kept else ""))
    if entry.get("kind") == "baseline":
        return "it's a starting point, not a change"
    return "it was already undone"
