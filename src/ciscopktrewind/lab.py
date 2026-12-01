"""The whole lab: watch every device, keep one timeline, choose what `undo` reverses.

Pure logic over a store and LabState reads; no Packet Tracer calls here, so it's
tested offline. Every device is tracked by its KEY (store.device_key: model + serial),
never by its display name, so a rename is one change and two devices that share a
name never flip (defect 19).

Three kinds of change, each one timeline "change" entry with a `scope`:
  ios       routers and switches: per-change snapshots (the proven IOS engine);
  facts     PCs, laptops, servers and their services (facts.py);
  topology  the canvas: cables, devices added/removed/renamed/moved/powered (topology.py).
A failed or partial read is never a change (`LabState.complete`, `DeviceState.unread`).

Choosing what undo/redo/rewind act on lives in timeline.py; the names here
(`choose_undo`, `undoable`, `rewound`, `UndoChoice`, `NothingToUndo`) are kept for
callers written against 0.2.
"""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import facts as facts_mod
from . import timeline as tl
from . import topology as topo_mod
from .console import ConsoleTracker, LogEntry
from .model import DeviceIdentity, Facts
from .normalize import config_digest
from .plan import diff_is_empty, plan
from .redact import redact
from .store import SnapshotStore, StoreError, device_key, new_snapshot
from .transports import DeviceState, LabState, Topology

Clock = Callable[[], str]
_ENDS = ("undo", "redo", "rewind", "abandoned")   # entries that close an intent (timeline.py)

GAP_S = 10.0                  # seconds between two reads (beyond the poll interval) that count as a gap
TYPED_KEEP = 20               # typed commands kept per device until its next change
TYPED_POLLS = 5               # ...and for at most this many polls
INTENT_TTL_S = 120.0
SLOW_S = 30.0                 # a stall shorter than this is "slow to answer", not "wasn't answering"          # an intent/undo/rewind older than this no longer explains a change
MIN_FREE_BYTES = 20 * 1024 * 1024


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_time(stamp: str) -> str:
    """'2026-12-01T10:14:30Z' -> '18:14:30' in the computer's own time zone."""
    try:
        return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone().strftime("%H:%M:%S")
    except ValueError:
        return stamp


def _seconds_between(a: str, b: str) -> float | None:
    try:
        ta = datetime.strptime(a, "%Y-%m-%dT%H:%M:%SZ")
        tb = datetime.strptime(b, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return None
    return (tb - ta).total_seconds()


def _duration(seconds: float) -> str:
    s = int(round(seconds))
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min"
    return f"{s // 3600} h {(s % 3600) // 60} min"


def describe_change(before: DeviceState, after: DeviceState) -> str:
    """What changed, in one line, from the commands that would make `before` into `after`.
    Never raises (defect 2): a plan the planner refuses still gets a plain line."""
    try:
        use_vlans = before.vlans is not None and after.vlans is not None
        steps = plan(before.config_text, after.config_text,
                     before.vlans if use_vlans else None, after.vlans if use_vlans else None).steps
    except Exception:                                  # noqa: BLE001 - UnsafePlanError, parse errors...
        return "configuration changed"
    if not steps:
        return "VLAN table changed"
    first = steps[0]
    where = " > ".join(first.parent)
    text = redact(first.line).replace("\n", " / ")
    more = f" (+{len(steps) - 1} more)" if len(steps) > 1 else ""
    return f"{(where + ': ') if where else ''}{text}{more}"


def _ios_same(a: DeviceState, b: DeviceState) -> bool:
    """Same configuration, whatever order PT printed the lines in (defect 21)."""
    va = tuple(sorted(a.vlans or (), key=lambda v: (v.number, v.name)))
    vb = tuple(sorted(b.vlans or (), key=lambda v: (v.number, v.name)))
    if va != vb:
        return False
    try:
        return diff_is_empty(a.config_text, b.config_text)
    except Exception:                                  # noqa: BLE001 - fall back to the canonical text
        try:
            return config_digest(a.config_text) == config_digest(b.config_text)
        except Exception:                              # noqa: BLE001
            return a.config_text == b.config_text


def _under(key: str, prefixes) -> bool:
    return any(key.startswith(p) for p in prefixes)


def _facts_diff(before: Facts, after: Facts, unread: tuple[str, ...]) -> tuple:
    try:
        return tuple(facts_mod.diff(before, after, unread))
    except Exception:                                  # noqa: BLE001 - a bad value is not a crash
        b, a = dict(before), dict(after)
        return tuple(facts_mod.FactChange(k, b.get(k), a.get(k)) for k in sorted(set(b) | set(a))
                     if b.get(k) != a.get(k) and not _under(k, unread) and facts_mod.spec_for(k)
                     and not facts_mod.spec_for(k).secret)


def _old_unread(old: DeviceState, unread: tuple[str, ...]) -> tuple[str, ...]:
    """A stored baseline with no service keys never had services read (fast-tier first sight):
    its absence is not a difference, whichever session reads them first."""
    if any(k.startswith("svc.") for k, _ in (old.facts or ())):
        return unread
    return unread + ("svc.",)


def _stable(facts: Facts) -> Facts:
    """Facts without the ones that change by themselves (DHCP-assigned...): snapshot ids
    include every fact, so a DHCP renewal must not look like a new state."""
    try:
        drop = facts_mod.volatile_keys(facts)
    except Exception:                                  # noqa: BLE001 - keep everything
        return facts
    return tuple(kv for kv in facts if kv[0] not in drop)


def _facts_describe(changes: tuple) -> str:
    try:
        return facts_mod.describe(changes)
    except Exception:                                  # noqa: BLE001
        return "settings changed"


def _topo_describe(change) -> str:
    try:
        return topo_mod.describe(change)
    except Exception:                                  # noqa: BLE001
        return "the canvas changed"


@dataclass
class _Seen:
    key: str
    name: str
    state: DeviceState
    snapshot_id: str | None
    never: tuple[str, ...] = ()       # fact prefixes never read for this host (no baseline for them yet)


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


def _merge_topology(old: Topology, new: Topology) -> Topology:
    """An incomplete read: what was read, plus what wasn't (never a removal)."""
    devs = {d.key: d for d in old.devices}
    devs.update({d.key: d for d in new.devices})
    taken = {(l.a_key, l.a_port) for l in new.links} | {(l.b_key, l.b_port) for l in new.links}
    links = set(new.links) | {l for l in old.links
                              if (l.a_key, l.a_port) not in taken and (l.b_key, l.b_port) not in taken}
    fields = {"devices": tuple(sorted(devs.values(), key=lambda d: d.key)),
              "links": tuple(sorted(links, key=lambda l: (l.a_key, l.a_port, l.b_key, l.b_port, l.cable)))}
    if hasattr(new, "notes"):
        notes = {n.id: n for n in getattr(old, "notes", ())}
        notes.update({n.id: n for n in new.notes})
        fields["notes"] = tuple(sorted(notes.values(), key=lambda n: n.id))
    if hasattr(new, "description") and new.description is None:
        fields["description"] = getattr(old, "description", None)
    return dataclasses.replace(new, **fields)


@dataclass
class _Gap:
    seconds: float
    why: str
    since: str = ""
    console_intact: bool = True
    cause: str = field(default="", init=False)

    def __post_init__(self):
        n = int(round(self.seconds))
        self.cause = (f"cause unknown: the computer was asleep for {n} s" if self.why == "asleep"
                      else f"cause unknown: Packet Tracer was slow to answer ({n} s)" if self.short
                      else f"cause unknown: Packet Tracer wasn't answering for {n} s")

    @property
    def short(self) -> bool:
        return self.why == "stall" and self.seconds < SLOW_S


class Watcher:
    """Call `poll(lab)` with each fresh read; it saves and records, and returns lines to print.

    With `log=True` it also keeps the CLI session log (console.py) and names the typed
    commands behind each change. Startup-config and reloads are tracked either way.

    For the caller:
      - `read_failed(reason)` after a read that raised: the next good read reports the gap;
      - `startup_wanted()` / `tier_wanted()`: what the next read should include;
      - `lab_changed(state)`: a different lab is open; `poll` then returns one line, records
        nothing, and `next_lab_id` says which lab to watch (take its lock, make a new Watcher);
      - `low_space`: True while the disk is nearly full (skip save points, keep watching).
    """

    STARTUP_EVERY = 5                      # polls between startup-config checks
    FULL_EVERY = 5                         # polls between full-tier reads (server services)

    def __init__(self, store: SnapshotStore, lab_id: str, clock: Clock = utc_now, log: bool = False, *,
                 interval: float = 0.0, wall: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic):
        self.store, self.lab_id, self.clock, self.log = store, lab_id, clock, log
        self.interval, self.wall, self.mono = interval, wall, mono
        self.seen: dict[str, _Seen] = {}                # IOS devices, by key
        self.hosts: dict[str, _Seen] = {}               # PCs/servers, by key (facts merged over unread parts)
        self.names: dict[str, str] = {}                 # key -> latest display name
        self.others: set[tuple[str, str, str]] | None = None   # 0.2 transports (no topology)
        self.links: set[tuple] | None = None
        self.topo: Topology | None = None
        self.topo_id: str | None = None
        self.open_moves: dict[str, tuple[object, str | None]] = {}
        self.trackers: dict[str, ConsoleTracker] = {}
        self.cursors: dict = store.console_cursor(lab_id) if log else {}
        self.log_failed = False
        self.polls = 0
        self.started = False
        self.uptime: dict[str, int] = {}
        self.restarting: set[str] = set()
        self.after_reload: set[str] = set()
        self.startup: dict[str, tuple[str | None, str | None]] = {}   # key -> (digest, text)
        self.want_startup: set[str] = set()                           # names, for read_lab
        self.save_cmd: dict[str, str] = {}
        self.pending: dict[str, list[tuple[int, LogEntry]]] = {}     # key -> typed since its last change
        self._last_cmd: dict[str, LogEntry | None] = {}
        self.gapped: set[str] = set()
        self.known_keys: set[str] = set(self._stored_lab_keys(lab_id))
        self.next_lab_id: str | None = None
        self.low_space = False
        self._space_said = False
        self._empty_said = False
        self._saw_empty = False             # a read with no devices: the caller's lab id is a placeholder
        self._save_failed: set[str] = set()
        self._failed_at: float | None = None
        self._failed_why = ""
        self._last_wall: float | None = None
        self._last_mono: float | None = None
        self._last_pt: int | None = None
        self._tail: list[dict] | None = None
        self._last_to: dict[str, str] | None = None
        self._step_failed: set[str] = set()
        self._read_mark: int | None = None  # timeline length when the caller began a read
        self._cutoff: int | None = None     # ...as seen by the poll that follows it
        self._tail_offset = 0
        self._emptied = False               # every device was deleted from a lab being watched
        self._emptied_keys: set[str] = set()   # ...and the keys it had then (to tell the same lab from another)
        self._switch_said = False
        self._switch_line = ""

    # -- what the caller asks -------------------------------------------------------

    def startup_wanted(self) -> bool | tuple[str, ...]:
        """Which startup-configs the next read should include."""
        self._mark_read()
        if self.polls % self.STARTUP_EVERY == 0:
            return True
        return tuple(sorted(self.want_startup))

    def tier_wanted(self) -> str:
        """"full" (server services too) on the first read and every FULL_EVERY polls."""
        self._mark_read()
        return "full" if self.polls % self.FULL_EVERY == 0 else "fast"

    def _mark_read(self) -> None:
        """A read is about to start: an op of ours written after this can't explain what it reads."""
        self._read_mark = len(self._timeline_all())

    def read_failed(self, reason: str = "") -> None:
        """The caller's read raised: remember when, so the next good read can say why."""
        if self._failed_at is None:
            self._failed_at = self.wall()
        self._failed_why = reason

    def lab_changed(self, state: LabState) -> bool:
        """True when the devices present belong to a different lab than the one watched."""
        present = self._present(state)
        keys = set(present)
        if not keys:
            return False
        known = self.known_keys
        both = keys & known
        if known and (2 * len(both) >= len(known) or 2 * len(both) >= len(keys)):
            return False
        if not known and self._emptied_keys:
            old = self._emptied_keys
            both = keys & old
            if 2 * len(both) >= len(old) or 2 * len(both) >= len(keys):
                self._emptied_keys = set()
                return False                # the same devices came back: same lab
        elif not known and not self._saw_empty:
            return False                    # the caller chose this lab for these devices
        try:
            target = self._pointer_lab(keys) or self.store.lab_for(sorted(keys), sorted(set(present.values())))
        except (StoreError, OSError) as exc:        # never stop the watch (defect 2)
            if not self._switch_said:
                self._switch_said = True
                self._switch_line = f"Can't switch history ({_what(exc)}); still watching."
            return False
        self._switch_said = False
        if target == self.lab_id:
            self.known_keys |= keys
            self._emptied_keys = set()
            return False
        self.next_lab_id = target
        return True

    # -- one read -------------------------------------------------------------------

    def poll(self, lab: LabState) -> list[str]:
        now = self.clock()
        self._tail = None
        self._cutoff, self._read_mark = self._read_mark, None
        lines: list[str] = []
        present = self._present(lab)
        deleted = (not present and not lab.restarting and lab.complete
                   and bool(self.seen or self.hosts or (self.topo is not None and self.topo.devices)))
        if not present and not lab.restarting and not deleted:
            self._tick(lab)
            self._saw_empty = self._saw_empty or (lab.complete and not self.known_keys and not self._emptied)
            if lab.complete and not self._empty_said:
                self._empty_said = True
                return ["No devices yet; watching starts when you add one."]
            return []
        self._empty_said = False
        if deleted:                                 # everything was deleted: record it, keep this lab
            self._emptied_keys = self._emptied_keys | self.known_keys | set(self.seen) | set(self.hosts)
            self.known_keys = set()
            self._emptied = True
        if self.lab_changed(lab):
            names = sorted(set(present.values()))
            shown = ", ".join(names[:3]) + (" ..." if len(names) > 3 else "")
            if self.known_keys:
                return [f"A different lab is open now ({shown}); watching it instead."]
            return [f"Devices found ({shown}); watching them."]
        self.known_keys |= set(present)
        if self._switch_line:
            lines.append(self._switch_line)
            self._switch_line = ""
        self._check_space(lines)
        first_poll = not self.started
        self.started = True
        self.polls += 1
        gap = self._gap(now, lab, first_poll)
        self.gapped = set()
        if self._last_to is None:                   # once per session: for "unwatched" at first sight
            self._last_to = self._last_states()
        last_to = self._last_to
        current = self._ios_current(lab)
        # Names shared by two routers/switches can't be told apart in console reads: skip them.
        # (a device that is booting isn't in `current`: count the ones seen earlier too)
        holders: dict[str, set[str]] = {}
        for key, (name, _) in current.items():
            holders.setdefault(name, set()).add(key)
        for key, s in self.seen.items():
            if key not in current:
                holders.setdefault(s.name, set()).add(key)
        dup = {n for n, ks in holders.items() if len(ks) > 1}
        name_key = {name: key for key, (name, _) in current.items() if name not in dup}
        name_key.update({s.name: k for k, s in self.seen.items() if s.name not in name_key and s.name not in dup})
        console_keys: set[str] = set()
        if self.log:
            console_keys = self._step("console", lambda: self._read_consoles(now, lab, current, name_key, lines),
                                      lines, set())
        if gap is not None:
            gap.console_intact = self.log and not self.gapped
            lines += self._step("gap", lambda: self._record_gap(now, gap), lines)
        lines += self._step("reload", lambda: self._reloads(now, lab, current, name_key), lines)
        for key, (name, state) in current.items():
            lines += self._guarded(key, name, lambda: self._ios_one(now, key, name, state, first_poll, last_to,
                                                                    console_keys, gap, lab))
        self.after_reload -= set(current)          # back up: later changes are typed again
        for name, st in lab.hosts:
            key = self._key(st.identity, name, lab)
            lines += self._guarded(key, name, lambda: self._host_one(now, key, name, st, first_poll, last_to, gap, lab))
        lines += self._step("startup", lambda: self._startups(now, current, lab.consoles, dup), lines)
        lines += self._step("removed", lambda: self._removed(now, lab, current), lines)
        if lab.topology is not None:
            lines += self._step("topology", lambda: self._topology(now, lab, first_poll, gap), lines)
        else:
            lines += self._step("cables", lambda: self._others_and_cables(now, lab, first_poll), lines)
        if first_poll:
            lines.insert(0, self._header(lab))
        self._tick(lab)
        return lines

    # -- the parts of a read --------------------------------------------------------

    def _header(self, lab: LabState) -> str:
        ios = [n for n, _ in lab.devices]
        if not lab.hosts and lab.topology is None:      # a 0.2 transport: 0.2 wording, unchanged
            rest = ", ".join(o[0] for o in lab.others)
            return (f"Watching {len(lab.devices) + len(lab.others)} devices. "
                    f"Every change on {', '.join(ios) or 'none'} can be undone one by one"
                    + (f"; {rest} and the cabling are covered by save points." if rest else "."))
        hosts = [n for n, _ in lab.hosts]
        rest = [o[0] for o in lab.others if o[0] not in set(hosts) | set(ios)]
        canvas = " and the cabling" if lab.topology is not None else ""
        return (f"Watching {len(ios) + len(hosts) + len(rest)} devices. "
                f"Every change on {', '.join(ios + hosts) or 'none'}{canvas} can be undone one by one"
                + (f"; {', '.join(rest)} {'is' if len(rest) == 1 else 'are'} covered by save points." if rest
                   else "."))

    def _ios_current(self, lab: LabState) -> dict[str, tuple[str, DeviceState]]:
        out: dict[str, tuple[str, DeviceState]] = {}
        for name, state in lab.devices:
            out[self._key(state.identity, name, lab)] = (name, state)
        return out

    def _ios_one(self, now, key, name, state, first_poll, last_to, console_keys, gap, lab) -> list[str]:
        lines: list[str] = []
        prev = self.seen.get(key)
        self.names[key] = name
        if prev is not None and _ios_same(prev.state, state):
            self.seen[key] = dataclasses.replace(prev, name=name)   # a reorder: nothing to record
            return lines
        snap = new_snapshot(state.config_text, state.vlans or (), state.identity, source="ciscopktrewind start",
                            taken_at=now)
        if prev is None:
            self.store.save(snap)
            lines += self._first_sight(now, key, name, snap.id, first_poll, last_to, lab,
                                       lambda old: _ios_same(old_state(old), state),
                                       lambda old: describe_change(old_state(old), state), "ios")
        else:
            summary = describe_change(prev.state, state)
            self.store.save(snap)
            ours = self._is_ours(key, name, snap.id, state, "ios")
            extra, why = {}, ""
            if ours:
                extra = {"via": "ours"}
            elif key in self.after_reload:
                extra, why = {"via": "reload"}, " (loaded from startup-config by the reload)"
            elif self.log and key in console_keys:
                cmds = _config_commands(self._typed(key))
                if cmds and key not in self.gapped:
                    extra, why = {"via": "cli", "typed": cmds[-20:]}, f" (you typed {_quoted(cmds)})"
                elif gap is not None:
                    extra, why = {"via": "unknown"}, f" ({gap.cause})"
                elif key in self.gapped:        # what was typed may be in the lost text
                    extra, why = {"via": "unknown"}, " (cause unknown: some CLI text was lost)"
                else:
                    extra, why = {"via": "outside"}, " (changed outside the CLI tab)"
            elif gap is not None:
                extra, why = {"via": "unknown"}, f" ({gap.cause})"
            self._record(now, "change", name, key, prev.snapshot_id, snap.id,
                         "ciscopktrewind undo" if ours else summary, ours=ours, scope="ios", **extra)
            if not ours:
                lines.append(f"{local_time(now)} {name}: {summary}{why}")
        self.pending.pop(key, None)
        self.seen[key] = _Seen(key, name, state, snap.id)
        return lines

    def _first_sight(self, now, key, name, snap_id, first_poll, last_to, lab, same, describe, scope) -> list[str]:
        """A device seen for the first time this session. A state different from the last one
        recorded for its key is "changed while nothing was watching"."""
        old_id = last_to.get(key)
        if old_id and old_id != snap_id:
            old = self._load(key, old_id, lab)
            if old is not None and not same(old):
                summary = describe(old)
                self._record(now, "unwatched", name, key, old_id, snap_id,
                             f"changed while nothing was watching: {summary}", scope=scope)
                return [f"{local_time(now)} {name}: changed while nothing was watching ({summary})"]
        self._record(now, "baseline", name, key, None, snap_id, "starting point", scope=scope)
        if not first_poll and lab.topology is None:
            return [f"{local_time(now)} {name}: new device, starting point saved"]
        return []

    def _load(self, key, snap_id, lab):
        ident = self._identity_for(key, lab)
        if ident is None:
            return None
        try:
            return self.store.load(ident, snap_id)
        except Exception:                              # noqa: BLE001 - unreadable: treat as a new baseline
            return None

    def _identity_for(self, key, lab) -> DeviceIdentity | None:
        for name, st in tuple(lab.devices) + tuple(lab.hosts):
            if self._key(st.identity, name, lab) == key:
                return st.identity
        return None

    def _host_one(self, now, key, name, st: DeviceState, first_poll, last_to, gap, lab) -> list[str]:
        lines: list[str] = []
        prev = self.hosts.get(key)
        self.names[key] = name
        unread = tuple(st.unread)
        cur = dict(st.facts)
        tier = getattr(lab, "tier", None)               # services only when the full tier was read
        if tier != "full" and (tier == "fast" or not any(k.startswith("svc.") for k in cur)):
            unread += ("svc.",)                          # (no tier: an old fake; infer from the keys)
        if prev is not None:
            for k, v in prev.state.facts:                # keep what wasn't read this time
                if _under(k, unread) and k not in cur:
                    cur[k] = v
        never = unread if prev is None else tuple(          # prefixes with no baseline yet
            p for p in prev.never if any(p.startswith(u) or u.startswith(p) for u in unread))
        merged = tuple(sorted(cur.items()))
        state = dataclasses.replace(st, facts=merged)
        snap = new_snapshot(st.config_text, st.vlans or (), st.identity, source="ciscopktrewind start",
                            taken_at=now, facts=_stable(merged))
        if prev is None:
            self.store.save(snap)
            lines += self._first_sight(now, key, name, snap.id, first_poll, last_to, lab,
                                       lambda old: not _facts_diff(old.facts, merged, _old_unread(old, unread)),
                                       lambda old: _facts_describe(_facts_diff(old.facts, merged,
                                                                               _old_unread(old, unread))),
                                       "facts")
            self.hosts[key] = _Seen(key, name, state, snap.id, never)
            return lines
        # sections never read before have no baseline: reading them now is not a change
        changes = _facts_diff(prev.state.facts, merged, unread + prev.never)
        if not changes:
            if len(never) < len(prev.never):            # first read of those sections: the new baseline
                self.store.save(snap)
                self._record(now, "baseline", name, key, None, snap.id, "starting point", scope="facts")
                self.hosts[key] = _Seen(key, name, state, snap.id, never)
            else:
                self.hosts[key] = dataclasses.replace(prev, name=name)
            return lines
        self.store.save(snap)
        summary = _facts_describe(changes)
        ours = self._is_ours(key, name, snap.id, state, "facts")
        if ours:
            extra, why = {"via": "ours"}, ""
        elif gap is not None:
            extra, why = {"via": "unknown"}, f" ({gap.cause})"
        else:
            extra, why = {"via": "outside"}, " (changed outside the CLI tab)"
        self._record(now, "change", name, key, prev.snapshot_id, snap.id,
                     "ciscopktrewind undo" if ours else summary, ours=ours, scope="facts",
                     keys=[c.key for c in changes], **extra)
        if not ours:
            lines.append(f"{local_time(now)} {name}: {summary}{why}")
        self.hosts[key] = _Seen(key, name, state, snap.id, never)
        return lines

    def _removed(self, now, lab: LabState, current: dict) -> list[str]:
        """IOS devices and hosts no longer in the read. Never from an incomplete read; with a
        topology read, the canvas diff reports it (one line, not two)."""
        if not lab.complete:
            return []
        lines = []
        restarting = set(lab.restarting)
        host_keys = {self._key(st.identity, n, lab) for n, st in lab.hosts}
        for book, here in ((self.seen, set(current)), (self.hosts, host_keys)):
            for key in [k for k in book if k not in here and book[k].name not in restarting]:
                seen = book.pop(key)
                if lab.topology is None:
                    self._record(now, "removed", seen.name, key, seen.snapshot_id, None,
                                 "device removed (only a save point can bring it back)")
                    lines.append(f"{local_time(now)} {seen.name}: removed from the lab")
        return lines

    def _guarded(self, key: str, name: str, step: Callable[[], list[str]]) -> list[str]:
        """One device's step; a store failure is said once and never stops the watch (defect 2)."""
        try:
            out = step()
            self._save_failed.discard(key)
            return out
        except Exception as exc:                       # noqa: BLE001 - nothing may stop `start` (defect 2)
            if key in self._save_failed:
                return []
            self._save_failed.add(key)
            return [f"{local_time(self.clock())} {name}: couldn't save this change ({_what(exc)}); still watching."]

    def _step(self, label: str, step: Callable, lines: list[str], default=None):
        """One part of a poll that isn't one device's; a failure is said once (defect 2)."""
        try:
            out = step()
            self._step_failed.discard(label)
            return out
        except Exception as exc:                       # noqa: BLE001 - nothing may stop `start`
            if label not in self._step_failed:
                self._step_failed.add(label)
                lines.append(f"{local_time(self.clock())} Couldn't record the {_STEP_WORDS.get(label, label)} "
                             f"({_what(exc)}); still watching.")
            return [] if default is None else default

    # -- topology --------------------------------------------------------------------

    def _topology(self, now, lab: LabState, first_poll: bool, gap: _Gap | None) -> list[str]:
        cur = lab.topology
        lines: list[str] = []
        for d in cur.devices:
            self.names[d.key] = d.name
        if self.topo is None:
            old_id = self._last_topo_id() if first_poll else None
            old = None
            if old_id:
                try:
                    old = self.store.load_topology(self.lab_id, old_id)
                except Exception:                      # noqa: BLE001 - unreadable: start fresh
                    old = None
            if not lab.complete:                       # a partial first read is no baseline
                if old is None:
                    return lines                       # wait for a complete read
                cur = _merge_topology(old, cur)
            new_id = self._save_topology(cur)
            changes = ()
            if old is not None and new_id and old_id != new_id:
                try:
                    changes = tuple(topo_mod.diff(old, cur))
                except Exception:                      # noqa: BLE001 - unreadable: start fresh
                    changes = ()
                if not lab.complete:
                    changes = tuple(c for c in changes if not c.kind.endswith("-removed"))
            if changes:
                summary = "; ".join(_topo_describe(c) for c in changes[:3]) + \
                    (f" (+{len(changes) - 3} more)" if len(changes) > 3 else "")
                self._record(now, "unwatched", "lab", None, old_id, new_id,
                             f"changed while nothing was watching: {summary}", scope="topology")
                lines.append(f"{local_time(now)} The canvas changed while nothing was watching ({summary})")
            else:
                self._record(now, "baseline", "lab", None, None, new_id, "starting point", scope="topology")
            self.topo, self.topo_id = cur, new_id
            return lines
        if not lab.complete:
            cur = _merge_topology(self.topo, cur)
        try:
            changes = tuple(topo_mod.diff(self.topo, cur))
        except Exception:                              # noqa: BLE001 - never stops the watch
            changes = ()
        if not lab.complete:
            changes = tuple(c for c in changes if not c.kind.endswith("-removed"))
        if not changes and not self.open_moves:
            self.topo = cur
            return lines
        before_id = self.topo_id
        new_id = self._save_topology(cur) if changes else self.topo_id
        moving: dict[str, object] = {}
        for c in changes:
            if c.kind != "device-moved":
                continue
            prev = self.open_moves.get(c.device_key)
            try:
                merged = topo_mod.coalesce_moves((c,), prev[0] if prev else None)
                merged = next((m for m in merged if m.kind == "device-moved" and m.device_key == c.device_key), c)
            except Exception:                          # noqa: BLE001
                merged = c
            moving[c.device_key] = merged
            self.open_moves[c.device_key] = (merged, prev[1] if prev else before_id)
        for key in [k for k in self.open_moves if k not in moving]:     # moves that have settled
            change, from_id = self.open_moves[key]
            lines += self._topo_record(now, change, from_id, new_id, gap)
            del self.open_moves[key]                 # only once it's on the timeline
        for c in changes:
            if c.kind != "device-moved":
                lines += self._topo_record(now, c, before_id, new_id, gap)
        self.topo, self.topo_id = cur, new_id
        return lines

    def _topo_record(self, now, change, from_id, to_id, gap) -> list[str]:
        summary = _topo_describe(change)
        a, b = change.after or {}, change.before or {}
        name = a.get("name") or b.get("name") or a.get("a_name") or b.get("a_name") \
            or self.names.get(change.device_key) or "lab"
        ours = self._is_ours(change.device_key, name, None, None, "topology")
        extra, why = {"via": "outside"}, ""
        if ours:
            extra = {"via": "ours"}
        elif gap is not None:
            extra, why = {"via": "unknown"}, f" ({gap.cause})"
        self._record(now, "change", name, change.device_key or None, from_id, to_id,
                     "ciscopktrewind undo" if ours else summary, ours=ours, scope="topology",
                     op=_topo_dict(change), **extra)
        return [] if ours else [f"{local_time(now)} {summary}{why}"]

    def _save_topology(self, topo: Topology) -> str | None:
        save = getattr(self.store, "save_topology", None)
        if save is None:
            return None
        try:
            return save(self.lab_id, topo)
        except (StoreError, OSError):
            return None

    def _last_topo_id(self) -> str | None:
        out: str | None = None
        points: dict[str, dict] = {}
        for e in self._timeline_all():
            kind = e.get("kind")
            if kind == "savepoint":
                points[str(e.get("name"))] = e
            elif kind == "rewind" and e.get("result", "checked") == "checked":
                point = points.get(str(e.get("to")))
                if point is not None:                  # 0.2 save points carry none: next read is a baseline
                    out = point.get("topo_id") if isinstance(point.get("topo_id"), str) else None
            elif e.get("scope") == "topology" and e.get("to") and kind in ("baseline", "change", "unwatched",
                                                                            "undo", "redo") \
                    and e.get("result", "checked") == "checked" and isinstance(e["to"], str):
                out = e["to"]
        return out

    # -- console log -------------------------------------------------------------

    def _read_consoles(self, now: str, lab: LabState, current: dict, name_key: dict, lines: list[str]) -> set[str]:
        """Feed each console read to its tracker; store the (redacted) entries. Keeps the
        typed commands per device until its next change. Returns the keys read."""
        rows: list[dict] = []
        read: set[str] = set()
        for name, con in lab.consoles:
            key = name_key.get(name)
            if key is None:
                continue
            read.add(key)
            host = current[key][1].identity.hostname if key in current else name
            tracker = self.trackers.get(key)
            if tracker is None:
                cursor = self.cursors.get(key) or self.cursors.get(name)   # 0.2 kept cursors by name
                tracker = self.trackers[key] = ConsoleTracker(host, cursor)
            entries = tracker.feed(con.output, host, now)
            rows += [e.to_json(name) for e in entries]
            new_cmds = self._keep_typed(key, entries)
            if any(e.kind == "gap" and "lost" in e.text for e in entries):
                self.gapped.add(key)
            cmd = _startup_command(new_cmds)
            if cmd:
                self.want_startup.add(name)
                self.save_cmd[key] = cmd
        if rows:
            try:
                self.store.append_console(self.lab_id, rows)
                self.cursors = {k: c for k, t in self.trackers.items() if (c := t.cursor())}
                self.store.save_console_cursor(self.lab_id, self.cursors)
            except (StoreError, OSError) as exc:
                if not self.log_failed:
                    lines.append(f"Can't write the CLI log ({exc}); still watching and saving changes.")
                self.log_failed = True
        return read

    def _keep_typed(self, key: str, entries: list[LogEntry]) -> list[LogEntry]:
        """Remember typed commands until the device's next change (defect 20). A command IOS
        rejected (an error right after it) is dropped: it changed nothing."""
        keep = self.pending.setdefault(key, [])
        new: list[LogEntry] = []
        for e in entries:
            if e.kind == "cmd" and not e.earlier:
                keep.append((self.polls, e))
                new.append(e)
                self._last_cmd[key] = e
            elif e.kind == "out":
                last = self._last_cmd.get(key)
                if e.error and last is not None and keep and keep[-1][1] is last:
                    keep.pop()
                self._last_cmd[key] = None
        del keep[:-TYPED_KEEP]
        return new

    def _typed(self, key: str) -> list[LogEntry]:
        return [e for p, e in self.pending.get(key, []) if self.polls - p < TYPED_POLLS]

    # -- reloads and startup-config -------------------------------------------------

    def _reloads(self, now: str, lab: LabState, current: dict, name_key: dict) -> list[str]:
        lines = []
        restarting = {name_key.get(n) for n in lab.restarting} - {None}
        for name, con in lab.consoles:
            key = name_key.get(name)
            if key is None:
                continue
            up, before = con.uptime_ms, self.uptime.get(key)
            dropped = up is not None and before is not None and up < before
            if up is not None:
                self.uptime[key] = up
            booting = key in restarting
            if (booting or dropped) and key not in self.restarting and key in self.seen:
                seen = self.seen[key]
                saved = self.startup.get(key, (None, None))[0]
                lost = saved is not None and saved != config_digest(seen.state.config_text)
                text = ("reloaded; changes not saved with write memory are gone from the device, "
                        f"but kept here as {seen.snapshot_id[:8]} (undo can bring them back)" if lost
                        else "reloaded")
                self._record(now, "reload", seen.name, key, seen.snapshot_id, None, text, lost=lost)
                lines.append(f"{local_time(now)} {seen.name}: {text}")
                self.after_reload.add(key)
                self.want_startup.add(name)
            if booting:
                self.restarting.add(key)
            else:
                self.restarting.discard(key)
        return lines

    def _startups(self, now: str, current: dict, consoles, dup=frozenset()) -> list[str]:
        lines = []
        by_name = {name: key for key, (name, _) in current.items() if name not in dup}
        for name, con in consoles:
            key = by_name.get(name)
            if con.startup is None or key is None:
                continue
            self.want_startup.discard(name)
            present = "hostname" in con.startup and "not present" not in con.startup[:200]
            digest, text = (config_digest(con.startup), con.startup) if present else (None, None)
            prev = self.startup.get(key)
            self.startup[key] = (digest, text)
            if prev is None or prev[0] == digest:
                continue
            state = current[key][1]
            kept = ""
            if prev[1] is not None:                   # keep the one that was replaced
                snap = new_snapshot(prev[1], (), state.identity, source="startup-config", taken_at=now)
                self.store.save(snap)
                kept = snap.id
            cause = self.save_cmd.pop(key, None)
            what = ("startup-config erased" if digest is None else
                    "startup-config overwritten" if prev[0] is not None else "startup-config saved")
            text = what + (f' (you typed "{cause}")' if cause else "")
            text += f"; the previous one is kept as {kept[:8]}" if kept else ""
            self._record(now, "startup", name, key, kept or None, None, text)
            lines.append(f"{local_time(now)} {name}: {text}")
        return lines

    # -- 0.2 transports: others and cables by name -------------------------------------

    def _others_and_cables(self, now: str, lab: LabState, first_poll: bool) -> list[str]:
        lines = []
        others, links = set(lab.others), {tuple(sorted([l[:2], l[2:4]])) + (l[4],) for l in lab.links}
        if self.others is None:
            self.others, self.links = others, links
            return lines
        for o in sorted(others - self.others):
            self._record(now, "added", o[0], None, None, None, f"{o[1]} added")
            lines.append(f"{local_time(now)} {o[0]}: added to the lab")
        for l in sorted(links - self.links):
            lines.append(self._cable(now, l, "plugged in"))
        if lab.complete:                               # a partial read never removes anything
            for o in sorted(self.others - others):
                self._record(now, "removed", o[0], None, None, None, f"{o[1]} removed")
                lines.append(f"{local_time(now)} {o[0]}: removed from the lab")
            for l in sorted(self.links - links):
                lines.append(self._cable(now, l, "unplugged"))
            self.others, self.links = others, links
        else:
            self.others, self.links = self.others | others, self.links | links
        return lines

    def _cable(self, now: str, link: tuple, what: str) -> str:
        (a, pa), (b, pb) = link[0], link[1]
        text = f"cable {a} {pa} - {b} {pb} {what}"
        self._record(now, "cable", f"{a}-{b}", None, None, None, text)
        return f"{local_time(now)} {text}"

    # -- gaps ---------------------------------------------------------------------------

    def _gap(self, now: str, lab: LabState, first_poll: bool) -> _Gap | None:
        if first_poll:
            last = next((e.get("at") for e in reversed(self._timeline()) if isinstance(e.get("at"), str)), None)
            secs = _seconds_between(last, now) if last else None
            if secs is not None and secs > GAP_S:
                return _Gap(secs, "not-watching", since=last)
            return None
        wall, mono = self.wall(), self.mono()
        dw = wall - self._last_wall if self._last_wall is not None else 0.0
        dm = mono - self._last_mono if self._last_mono is not None else 0.0
        dp = ((lab.pt_time_ms - self._last_pt) / 1000.0
              if lab.pt_time_ms is not None and self._last_pt is not None else 0.0)
        limit = self.interval + GAP_S
        if self._failed_at is not None and max(dw, wall - self._failed_at) > limit:
            return _Gap(max(dw, dp), "no-answer")
        if dw > limit and dw - dm > GAP_S:
            return _Gap(dw, "asleep")
        if max(dw, dp) > limit:
            return _Gap(max(dw, dp), "stall")
        return None

    def _tick(self, lab: LabState) -> None:
        self._last_wall, self._last_mono = self.wall(), self.mono()
        if lab.pt_time_ms is not None:
            self._last_pt = lab.pt_time_ms
        self._failed_at, self._failed_why = None, ""

    def _record_gap(self, now: str, gap: _Gap) -> list[str]:
        self._record(now, "gap", "lab", None, None, None, _gap_text(gap), seconds=int(round(gap.seconds)),
                     why=gap.why, console_intact=gap.console_intact)
        return [f"{local_time(now)} {_gap_text(gap)}"]

    # -- our own operations -------------------------------------------------------------

    def _timeline(self) -> list[dict]:
        if self._tail is None:
            try:
                full = self.store.timeline(self.lab_id)
                self._tail = full[-200:]
                self._tail_offset = len(full) - len(self._tail)
            except (StoreError, OSError):
                self._tail, self._tail_offset = [], 0
        return self._tail

    def _is_ours(self, key: str, name: str, snapshot_id: str | None, state: DeviceState | None, scope: str) -> bool:
        """Is this change the effect of our own undo/redo/rewind (defect 5)?

        - An OPEN intent (no end entry with its op_id yet, not older than INTENT_TTL_S) on this
          device, or on the whole lab (a rewind), says yes.
        - After the op ended, only devices the end entry lists in `keys` can still show its
          effect (PT applies an undo over several polls): yes when it reached the end entry's
          `to`; without a `to` (a rewind), only for its first change since the intent.
        - 0.2 undos carry no intent: the state must be where that undo put it (PT may
          reorder lines: same configuration counts, not just same text).
        Our own changes never stop the search; a student's change on the device does."""
        tail = self._timeline()
        now = self.clock()
        # ops of ours written after the read began can't explain what the read saw
        cut = None if self._cutoff is None else max(0, self._cutoff - self._tail_offset)
        closed = {e.get("op_id") for i, e in enumerate(tail)
                  if e.get("kind") in _ENDS and e.get("op_id") and (cut is None or i < cut)}
        numbered = self._numbered()

        def fresh(e: dict) -> bool:
            age = _seconds_between(e.get("at"), now) if e.get("at") else None
            return age is None or 0 <= age <= INTENT_TTL_S      # a clock set back is not "fresh"

        def mine(e: dict) -> bool:
            return (e.get("key") == key) if (e.get("key") and key) else e.get("device") == name

        def covers(e: dict) -> bool:
            if e.get("action") == "rewind" or e.get("device") == "lab":
                return True
            if mine(e) or key in (e.get("keys") or ()):
                return True
            for t in e.get("targets") or ():
                x = numbered.get(t) if isinstance(t, int) else None
                if x is not None and mine(x):
                    return True
            return False

        def changed_since_intent(i: int, op_id: str) -> bool:
            for x in reversed(tail[:i]):
                if x.get("kind") == "intent" and x.get("op_id") == op_id:
                    return False
                if x.get("kind") == "change" and mine(x):
                    return True
            return False

        for i in range(len(tail) - 1, -1, -1):
            e = tail[i]
            kind = e.get("kind")
            if cut is not None and i >= cut and kind in ("intent", "undo", "redo", "rewind", "abandoned"):
                continue
            if kind == "intent" and e.get("op_id") not in closed and fresh(e) and covers(e):
                return True
            if kind == "change" and mine(e) and (e.get("scope") or "ios") == scope \
                    and not (e.get("ours") or e.get("via") == "ours"):
                return False                           # the student changed it after any op of ours
            if kind in ("undo", "redo", "rewind") and e.get("op_id"):
                if not (fresh(e) and key and key in (e.get("keys") or ())):
                    continue                           # not expected to change this device
                if kind != "rewind" and isinstance(e.get("to"), str) and (snapshot_id or state is not None):
                    return self._legacy_undo_matches(e, snapshot_id, state, scope)   # reached where it put it?
                return not changed_since_intent(i, e["op_id"]) and not any(
                    x.get("kind") == "change" and mine(x) for x in tail[i + 1:])
            if kind == "undo" and not e.get("op_id") and mine(e):
                return self._legacy_undo_matches(e, snapshot_id, state, scope)
        return False

    def _numbered(self) -> dict[int, dict]:
        try:
            full = self.store.timeline(self.lab_id)
        except (StoreError, OSError):
            return {}
        return dict(enumerate(full, 1))

    def _legacy_undo_matches(self, e: dict, snapshot_id: str | None, state: DeviceState | None,
                             scope: str = "ios") -> bool:
        if e.get("to") == snapshot_id:
            return True
        if state is None or not e.get("to"):
            return False
        try:
            target = self.store.load(state.identity, e["to"])
        except Exception:                              # noqa: BLE001 - unknown target: not ours
            return False
        if scope == "facts":                           # hosts have no config text: compare the facts
            return not _facts_diff(target.facts or (), _stable(state.facts or ()), tuple(state.unread))
        return _ios_same(state, DeviceState(state.identity, target.config_text, target.vlans or None))

    # -- helpers ------------------------------------------------------------------------

    def _key(self, identity: DeviceIdentity, name: str, lab: LabState) -> str:
        """store.device_key; a device without a serial gets the canvas's (weak) key, by name."""
        if identity.serial:
            return device_key(identity)
        if lab.topology is not None:
            weak = next((d.key for d in lab.topology.devices if d.name == name), None)
            if weak:
                return weak
        return device_key(DeviceIdentity(identity.model, "\0name:" + name, name))

    def _present(self, lab: LabState) -> dict[str, str]:
        """key -> name of every device in the read."""
        out: dict[str, str] = {}
        for name, st in tuple(lab.devices) + tuple(lab.hosts):
            out[self._key(st.identity, name, lab)] = name
        if lab.topology is not None:
            for d in lab.topology.devices:
                out.setdefault(d.key, d.name)
        for name, model, serial in lab.others:
            k = device_key(DeviceIdentity(model, serial, name)) if serial else \
                self._key(DeviceIdentity(model, "", name), name, lab)
            out.setdefault(k, name)
        return out

    def _last_states(self) -> dict[str, str]:
        """key -> the last state the timeline recorded for it (snapshot id), for unwatched checks.
        Replays our own undo/redo/rewind too: they leave a device where they put it."""
        out: dict[str, str] = {}
        names: dict[str, str] = {}                     # device name -> key (to read a save point's `devices`)
        points: dict[str, dict] = {}
        for e in self._timeline_all():
            k, kind = e.get("key"), e.get("kind")
            scope = e.get("scope") or "ios"
            if k and e.get("device"):
                names[e["device"]] = k
            if kind == "savepoint":
                points[str(e.get("name"))] = e
            elif kind == "rewind" and e.get("result", "checked") == "checked":
                point = points.get(str(e.get("to")))
                if point is None:
                    continue
                ids = {}
                for dev, snap in (point.get("devices") or {}).items():
                    if isinstance(snap, str) and dev in names:
                        ids[names[dev]] = snap
                for key, snap in (point.get("facts_ids") or {}).items():
                    if isinstance(snap, str):
                        ids[key] = snap
                for key in list(out):                  # no id in the save point: next sight is a baseline
                    if key in ids:
                        out[key] = ids[key]
                    else:
                        out.pop(key)
            elif kind in ("undo", "redo") and e.get("result", "checked") == "checked":
                if scope == "topology":
                    continue
                target = k or (e["keys"][0] if len(e.get("keys") or ()) == 1 else None)
                if target and isinstance(e.get("to"), str):
                    out[target] = e["to"]
            elif not k or scope == "topology":
                continue
            elif kind in ("baseline", "change", "unwatched") and e.get("to"):
                out[k] = e["to"]
            elif kind == "removed":
                out.pop(k, None)
        return out

    def _timeline_all(self) -> list[dict]:
        try:
            return self.store.timeline(self.lab_id)
        except (StoreError, OSError):
            return []

    def _stored_lab_keys(self, lab_id: str) -> list[str]:
        import json
        try:
            data = json.loads((self.store.lab_dir(lab_id) / "lab.json").read_text(encoding="utf-8"))
            keys = data.get("device_keys", [])
            return [k for k in keys if isinstance(k, str)]
        except (OSError, ValueError, StoreError, AttributeError, TypeError):
            return []

    def _pointer_lab(self, keys: set[str]) -> str | None:
        get = getattr(self.store, "current_lab", None)
        try:
            cur = get() if get else None
        except Exception:                              # noqa: BLE001 - a bad pointer is no pointer
            cur = None
        lab_id = cur.get("lab_id") if isinstance(cur, dict) else None
        if not isinstance(lab_id, str) or lab_id == self.lab_id:
            return None
        known = set(self._stored_lab_keys(lab_id))
        return lab_id if known and 2 * len(known & keys) >= len(known) else None

    def _check_space(self, lines: list[str]) -> None:
        has = getattr(self.store, "has_space", None)
        try:
            ok = has(MIN_FREE_BYTES) if has else True
        except Exception:                              # noqa: BLE001 - can't tell: assume there's room
            ok = True
        self.low_space = not ok
        if ok:
            self._space_said = False
        elif not self._space_said:
            self._space_said = True
            lines.append("The disk is nearly full: save points are skipped until there's room again; "
                         "still watching and recording changes.")

    def _record(self, at, kind, device, key, before, after, summary, ours=False, **extra) -> None:
        entry = {"at": at, "kind": kind, "device": device, "key": key, "from": before, "to": after,
                 "summary": summary, "ours": ours, **extra}
        self.store.append_timeline(self.lab_id, entry)
        if self._tail is not None:
            self._tail.append(entry)
        if self._last_to is not None and key and (extra.get("scope") or "ios") != "topology":
            if kind in ("baseline", "change", "unwatched") and after:
                self._last_to[key] = after
            elif kind == "removed":
                self._last_to.pop(key, None)


_STEP_WORDS = {"console": "CLI log", "gap": "gap in watching", "reload": "reload check",
               "startup": "startup-config check", "removed": "removed devices", "topology": "canvas changes",
               "cables": "cable changes"}


def _what(exc: Exception) -> str:
    """Plain, secret-free words for an error: StoreError messages are ours; others by type."""
    return str(exc) if isinstance(exc, StoreError) else type(exc).__name__


def old_state(snap) -> DeviceState:
    return DeviceState(snap.identity, snap.config_text, snap.vlans or None)


def _gap_text(gap: _Gap) -> str:
    d = _duration(gap.seconds)
    if gap.why == "not-watching":
        since = f" (since {local_time(gap.since)})" if gap.since else ""
        return f"Nothing was watching for {d}{since}; checking what changed meanwhile."
    if gap.why == "asleep":
        return f"The computer was asleep for {d}; checking what changed meanwhile."
    if gap.why == "no-answer":
        return f"Packet Tracer wasn't answering for {d}; checking what changed meanwhile."
    if gap.short:
        return f"Packet Tracer was slow to answer ({int(round(gap.seconds))} s)."
    return f"Packet Tracer wasn't answering for {d}."


def _topo_dict(change) -> dict:
    try:
        return dataclasses.asdict(change)
    except TypeError:
        return {"kind": getattr(change, "kind", ""), "device_key": getattr(change, "device_key", ""),
                "before": dict(getattr(change, "before", {}) or {}), "after": dict(getattr(change, "after", {}) or {})}


# --- choosing what undo reverses (0.2 names; the logic is timeline.py) ----------------

UndoChoice = tl.Choice


class NothingToUndo(tl.NothingToDo):
    pass


def rewound(timeline: list[dict]) -> set[int]:
    """Numbers of entries a rewind took back (by replaying the timeline)."""
    return tl.rewound(timeline)


def undoable(timeline: list[dict], include_moves: bool = False) -> list[int]:
    """Numbers (1-based) of changes a person made that haven't been undone or rewound."""
    return tl.undoable(timeline, include_moves)


def choose_undo(timeline: list[dict], target: str | None = None) -> UndoChoice:
    """`target` None = the latest change in the lab; a device name = its latest change;
    a number = that change."""
    try:
        return tl.choose_undo(timeline, target)
    except tl.NothingToDo as exc:
        raise NothingToUndo(str(exc)) from None
