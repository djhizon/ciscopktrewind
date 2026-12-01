"""One operation layer for the text CLI, `--json` and the MCP server (0.3, package I).

Each function does the work and returns a Result; renderers only format it. Results never
contain secrets (redacted the same way as text output).

Conventions shared by every function here:
  - `lines` is the text output exactly as the CLI prints it on stdout. When the caller
    passes `out=` (the CLI does), each line is also handed to it as soon as it exists, so
    a long command streams and a question can be asked after the preview.
  - `data` is JSON-able, redacted, with the stable keys listed in each docstring. A data
    key "error" means the command stopped on an error: the CLI prints it on stderr as
    "ciscopktrewind: error: ..." (the 0.2 wording); its plain-words line is the last of
    `lines` (for MCP) and is not streamed.
  - Nothing here reads stdin. A command that would change the lab returns NEEDS_CONFIRM
    with `data["plan_id"]` unless `confirm=True`, `plan_id=` (apply exactly that plan:
    refused if the lab changed since), or an `ask(prompt) -> bool` callback says yes.
  - `store=` and `lab_factory=` (a callable returning (lab, close)) are for tests and the
    CLI; by default the real store and Packet Tracer are used.
"""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import inspect
import json
import os
import re
import signal
import sys
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import codes
from . import timeline as tl
from .model import DeviceIdentity
from .redact import redact
from .store import BusyError, SnapshotStore, StoreError, device_key, new_snapshot
from .transports import TransportError


@dataclass(frozen=True)
class Result:
    code: int                                # codes.py
    data: dict = field(default_factory=dict) # JSON-able, redacted; stable keys (documented per function)
    lines: tuple[str, ...] = ()              # the text output, exactly as the CLI prints it


MIN_FREE_BYTES = 20 * 1024 * 1024            # below this, save points are skipped (same as lab.py)
OLD_CHANGE_S = 6 * 3600                      # a bare undo of an older change asks again
HEARTBEAT_EVERY = 5.0                        # seconds between pointer heartbeats while watching
_EFFECT_KINDS = ("change", "unwatched", "cable", "added", "removed")
_RECORD_KINDS = ("baseline", "change", "unwatched", "reload", "startup", "added", "removed", "cable")

Out = Callable[[str], None]
Ask = Callable[[str], bool]


# --- plumbing ------------------------------------------------------------------------------


class _Run:
    """A command's lines; each one is echoed to `out` as it's produced."""

    def __init__(self, out: Out | None = None, keep: bool = True):
        self.lines: list[str] = []
        self.out, self.keep = out, keep

    def say(self, *lines: str) -> None:
        for line in lines:
            line = redact(str(line))
            if self.keep:
                self.lines.append(line)
            if self.out is not None:
                self.out(line)

    def done(self, code: int, data: dict | None = None) -> Result:
        return Result(code, _clean(data or {}), tuple(self.lines))

    def error(self, code: int, message: str, data: dict | None = None, line: str | None = None) -> Result:
        """Stop on an error: data["error"] (the CLI prints it on stderr), plus a plain line
        for MCP that isn't streamed."""
        message = redact(str(message))
        d = dict(data or {})
        d["error"] = message
        return Result(code, _clean(d), tuple(self.lines) + (redact(line or message),))


def _clean(value):
    """Redact every string in a JSON-able value (belt and braces: invariant 9)."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


def _connect_lab():
    """(PTLab, close): the real Packet Tracer."""
    from .transports import pt_bridge
    from .transports.pt import PTLab
    sender = pt_bridge.connect()
    return PTLab(sender), sender.close


def _store(store) -> SnapshotStore:
    return store if store is not None else SnapshotStore()


def _safely(run: _Run, body: Callable[[], Result]) -> Result:
    """Expected failures become results; anything else propagates (the CLI prints it)."""
    try:
        return body()
    except BusyError as exc:
        return run.error(codes.BUSY, _busy_text(exc.holder))
    except TransportError as exc:
        return run.error(codes.UNREACHABLE, str(exc), line=f"Can't reach Packet Tracer: {exc}")
    except StoreError as exc:
        return run.error(codes.FAILED, str(exc))
    except OSError as exc:
        return run.error(codes.FAILED, disk_message(exc))


def _with_last_point(store: SnapshotStore, run: _Run, result: Result, out: Out | None) -> Result:
    """Packet Tracer can't be reached (closed, crashed with unsaved work): name the lab's last
    save point and the command that gets it back."""
    if result.code != codes.UNREACHABLE:
        return result
    try:
        cur = store.current_lab()
        points = store.checkpoints(cur["lab_id"]) if cur else []
    except Exception:                                  # noqa: BLE001 - a hint only: never hide the real error
        return result
    if not points:
        return result
    p = points[-1]
    h = handle(points, p)
    line = (f"Your last save point is from {_when(p['at'])}: reopen Packet Tracer, then run "
            f"ciscopktrewind rewind {_q(h)}")
    if out is not None:
        out(redact(line))
    return Result(result.code, _clean({**result.data, "last_save_point": {"when": _when(p["at"]), "handle": h}}),
                  result.lines + (redact(line),))


def disk_message(exc: OSError) -> str:
    """Plain words for a file error; a full disk says so and how to go on."""
    import errno
    if getattr(exc, "errno", None) == errno.ENOSPC:
        return "the disk is full: free some space, then run the command again"
    return str(exc)


def _busy_text(holder: dict) -> str:
    since = _hhmm(holder.get("started"))
    what = "watching" if holder.get("kind") == "watch" else "changing"
    return (f"Another ciscopktrewind is {what} this lab right now (process {holder.get('pid')}"
            + (f", since {since}" if since else "") + "). Wait for it to finish, then run the command again.")


def _read(lab, *, console=False, startup=(), tier="fast"):
    """lab.read_lab, also for 0.2-style labs whose read_lab has no `tier`."""
    fn = lab.read_lab
    try:
        params = inspect.signature(fn).parameters
        has_tier = "tier" in params or any(p.kind is p.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        has_tier = True
    if has_tier:
        return fn(console=console, startup=startup, tier=tier)
    return fn(console=console, startup=startup)


def _active_file(lab) -> str:
    try:
        return str(lab.active_file() or "")
    except Exception:                                  # noqa: BLE001 - unknown is ""
        return ""


@contextlib.contextmanager
def _hold_interrupts(run: _Run):
    """Ctrl+C during a change is held until the step returns (the caller then records it)."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    hit: list[int] = []
    try:
        old = signal.signal(signal.SIGINT, lambda signum, frame: hit.append(signum))
    except (ValueError, OSError):
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, old)
        if hit:
            run.say("Ctrl+C was held until this step finished, so the lab isn't left half-changed.")


# --- time words ----------------------------------------------------------------------------


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _local(stamp) -> datetime | None:
    try:
        return datetime.strptime(str(stamp), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone()
    except ValueError:
        return None


def _when(stamp) -> str:
    """18:14:30 today; "Nov 29 18:14:30" on another day."""
    t = _local(stamp)
    if t is None:
        return str(stamp)
    if t.date() == datetime.now().astimezone().date():
        return t.strftime("%H:%M:%S")
    return t.strftime("%b %d %H:%M:%S")


def _hhmm(stamp) -> str:
    t = _local(stamp)
    return "" if t is None else (t.strftime("%H:%M") if t.date() == datetime.now().astimezone().date()
                                 else t.strftime("%b %d %H:%M"))


_NUM_WORDS = {2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine", 10: "ten"}


def _ago(stamp, now: float | None = None) -> str | None:
    """'two days ago' when `stamp` is older than OLD_CHANGE_S, else None."""
    t = _local(stamp)
    if t is None:
        return None
    s = (now if now is not None else time.time()) - t.timestamp()
    if s < OLD_CHANGE_S:
        return None
    if s < 86400:
        return f"{int(s // 3600)} hours ago"
    days = int(s // 86400)
    if days == 1:
        return "yesterday"
    return f"{_NUM_WORDS.get(days, str(days))} days ago"


def _q(text: str) -> str:
    """A command-line argument, double-quoted when it needs to be (works in every shell)."""
    return f'"{text}"' if re.search(r"[\s'\"&|<>()^%!;]", text) or not text else text


# --- labs ----------------------------------------------------------------------------------


def _lab_keys(state) -> tuple[list[str], list[str]]:
    """The 0.2 formula (same lab ids as 0.2): IOS keys + every other device's key."""
    keys = [device_key(st.identity) for _, st in state.devices]
    keys += [device_key(DeviceIdentity(model, serial, name)) for name, model, serial in state.others]
    names = [n for n, _ in state.devices] + [o[0] for o in state.others]
    return keys, names


def _all_keys(state) -> list[str]:
    keys = set(_lab_keys(state)[0])
    keys |= {device_key(st.identity) for _, st in getattr(state, "hosts", ()) if st.identity.serial}
    topo = getattr(state, "topology", None)
    if topo is not None:
        keys |= {d.key for d in topo.devices}
    return sorted(keys)


def _stored_keys(store: SnapshotStore, lab_id: str) -> set[str]:
    try:
        data = json.loads((store.lab_dir(lab_id) / "lab.json").read_text(encoding="utf-8"))
        return {k for k in data.get("device_keys", []) if isinstance(k, str)}
    except (OSError, ValueError, StoreError, AttributeError, TypeError):
        return set()


_REWOUND_SUFFIX = re.compile(r"( \(rewound to [^)]*\)( \d+)?)+$")


def _base(path: str) -> str:
    """A lab file's name without folder, extension or any number of our " (rewound to ...)"
    suffixes (a rewind of a rewound copy stacks them), case kept."""
    name = re.split(r"[\\/]", path)[-1]
    name = re.sub(r"\.(pkt|pka)$", "", name, flags=re.I)
    return _REWOUND_SUFFIX.sub("", name).strip()


def _stem(path: str) -> str:
    return _base(path).lower()


def resolve_lab(store: SnapshotStore, state, lab=None, create: bool = True) -> str:
    """Which stored lab the open lab is: the lab pointer first (same file, or most of its
    devices present), then device overlap (store.lab_for)."""
    keys, names = _lab_keys(state)
    cur = store.current_lab()
    if cur:
        active = _active_file(lab) if lab is not None else ""
        if cur.get("active_file") and active and _stem(cur["active_file"]) == _stem(active):
            return cur["lab_id"]
        known = _stored_keys(store, cur["lab_id"])
        if not keys:
            return cur["lab_id"]
        both = known & set(keys)
        if known and (2 * len(both) >= len(known) or 2 * len(both) >= len(set(keys))):
            return cur["lab_id"]
    return store.lab_for(keys, names, create)


def _connect_probe():
    """(PTLab, close) only if Packet Tracer answers right now: no waiting, no bridge started."""
    from .transports import pt_bridge
    from .transports.pt import PTLab
    sender = pt_bridge.connect(wait_for_pt=0, host_if_missing=False)
    return PTLab(sender), sender.close


def _known_lab_info(store: SnapshotStore, lab_factory) -> tuple[str | None, dict]:
    """(lab id, {"file": the lab file's name or None, "verified": bool}) for read-only commands
    and forget (defects 22, 37).

    While a watcher is running the pointer is the lab being watched. Otherwise the pointer may
    be stale (another lab is open now, and `undo N` acts on the open one), so Packet Tracer is
    asked which lab is open; the pointer is used only when it can't be reached (verified False)."""
    cur = store.current_lab()
    info: dict = {"file": _basename(cur["active_file"]) if cur and cur.get("active_file") else None,
                  "verified": True}
    if cur and cur.get("watching"):
        return cur["lab_id"], info
    labs = store.root / "labs"
    if not cur and (not labs.is_dir() or not any(labs.iterdir())):
        return None, info
    try:
        lab, close = (lab_factory or _connect_probe)()
        try:
            active = _active_file(lab)
            lab_id = resolve_lab(store, _read(lab), lab, create=False)
        finally:
            close()
    except (TransportError, OSError):
        if cur:
            info["verified"] = False
            return cur["lab_id"], info
        return None, info
    if active:
        info["file"] = _basename(active)
    elif cur and cur["lab_id"] != lab_id:
        info["file"] = None
    return lab_id, info


def _known_lab(store: SnapshotStore, lab_factory) -> str | None:
    return _known_lab_info(store, lab_factory)[0]


def _unverified_note(info: dict) -> str | None:
    if info.get("verified"):
        return None
    what = f" ({info['file']})" if info.get("file") else ""
    return (f"Packet Tracer isn't reachable, so this is the last lab ciscopktrewind watched{what}. If another "
            "lab is open now, its numbers differ.")


def _nothing_recorded(store: SnapshotStore, root_existed: bool | None = None) -> str:
    """`root_existed`: whether the store folder was there before this command touched it (resolving
    the lab and taking the lock recreate it)."""
    text = "Nothing recorded for this lab. Run start first: ciscopktrewind start"
    if not (store.root.exists() if root_existed is None else root_existed):
        text += (f" (there's no history folder at {store.root}: it's new, or it was deleted; "
                 "start creates it again)")
    return text


def _watch_note(store: SnapshotStore, lab_id: str) -> tuple[str | None, dict]:
    """("Not watching since 18:40 ..." or None, data about the watcher)."""
    info: dict = {"watching": False, "watcher_pid": None, "watching_since": None, "not_watching_since": None}
    try:
        holder = store.lock_holder(lab_id, "watch")
    except (StoreError, OSError):
        holder = None
    if holder:
        info.update(watching=True, watcher_pid=holder.get("pid"), watching_since=_hhmm(holder.get("started")))
        return None, info
    cur = store.current_lab()
    since = cur.get("heartbeat_at") if cur and cur.get("lab_id") == lab_id else None
    if not since:
        return None, info
    info["not_watching_since"] = _hhmm(since)
    return (f"Not watching since {_hhmm(since)}: changes made now aren't recorded. "
            "Watch again with: ciscopktrewind start --background"), info


# --- save points -----------------------------------------------------------------------------


def _stable(facts):
    try:
        from .facts import volatile_keys
        drop = volatile_keys(tuple(facts))
    except Exception:                                  # noqa: BLE001 - keep everything
        return tuple(facts)
    return tuple(kv for kv in facts if kv[0] not in drop)


@contextlib.contextmanager
def _hold_signals():
    """Hold Ctrl+C and `stop`'s SIGTERM until the block ends, then raise KeyboardInterrupt (so the
    caller still stops, but never between two writes that belong together)."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    hit: list[int] = []
    saved = []
    for name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            saved.append((sig, signal.signal(sig, lambda signum, frame: hit.append(signum))))
        except (ValueError, OSError):
            continue
    try:
        yield
    finally:
        for sig, old in saved:
            with contextlib.suppress(ValueError, OSError):
                signal.signal(sig, old)
    if hit:
        raise KeyboardInterrupt


def take_save_point(lab, store: SnapshotStore, lab_id: str, state, reason: str, label: str | None = None) -> dict:
    """Save the whole lab (Packet Tracer's own file format) into the private store, with a
    manifest of every IOS config, host's settings and the canvas, and a timeline entry that
    carries the same ids (for rewind's checks and the timeline replay)."""
    data = lab.save_to_bytes()
    devices: dict[str, str] = {}
    for name, st in state.devices:
        snap = new_snapshot(st.config_text, st.vlans or (), st.identity, source=f"save point: {reason}")
        store.save(snap)
        devices[name] = snap.id
    facts_ids: dict[str, str] = {}
    facts_unread: dict[str, list[str]] = {}
    for name, st in getattr(state, "hosts", ()):
        fs = _stable(st.facts)
        if not st.identity.serial or not fs:
            continue
        snap = new_snapshot(st.config_text, st.vlans or (), st.identity, source=f"save point: {reason}", facts=fs)
        store.save(snap)
        facts_ids[device_key(st.identity)] = snap.id
        facts_unread[device_key(st.identity)] = sorted(str(u) for u in (getattr(st, "unread", None) or ()))
    topo_id = None
    if getattr(state, "topology", None) is not None:
        with contextlib.suppress(StoreError, OSError):
            topo_id = store.save_topology(lab_id, state.topology)
    active = _active_file(lab)
    # The checkpoint and its timeline entry go together: an interrupt is held until both are
    # written, and a checkpoint whose entry can't be written is removed (an orphan would make
    # rewind treat the whole timeline as "later").
    with _hold_signals():
        m = store.save_checkpoint(lab_id, data, reason=reason, at=utc_now(), devices=devices, label=label,
                                  active_file=active or None, device_keys=_all_keys(state),
                                  facts_ids=facts_ids, topo_id=topo_id)
        if facts_unread:
            # What the read couldn't see (a fast-tier read has no svc.* keys): rewind's check must
            # not call that a difference. The store has no field for it, so add it to the manifest.
            m["facts_unread"] = facts_unread
            try:
                store._write_atomic(store.lab_dir(lab_id) / "checkpoints" / f"{m['name']}.json",
                                    json.dumps(m, sort_keys=True))
            except Exception:                          # noqa: BLE001 - _check_rewind falls back to the keys
                m.pop("facts_unread", None)
        summary = f"save point: whole lab ({reason})" if not label else f"save point: whole lab ({reason}: {label})"
        try:
            store.append_timeline(lab_id, {"at": m["at"], "kind": "savepoint", "device": "lab", "name": m["name"],
                                           "label": label, "reason": reason, "summary": summary, "ours": True,
                                           "devices": devices, "facts_ids": facts_ids, "topo_id": topo_id})
        except BaseException:
            cdir = store.lab_dir(lab_id) / "checkpoints"
            for ext in (".pkt", ".json"):
                with contextlib.suppress(OSError):
                    (cdir / f"{m['name']}{ext}").unlink()
            raise
    return m


def _local_hour(p: dict) -> int | None:
    t = _local(p.get("at"))
    return None if t is None else t.hour


def _local_hms(p: dict) -> str:
    t = _local(p.get("at"))
    return "" if t is None else t.strftime("%H:%M:%S")


def _match_points(points: list[dict], when: str) -> tuple[list[dict], list[dict]]:
    """(by number, by time/name) candidates for `when`. Numbers count newest first."""
    w = when.strip()
    newest = list(reversed(points))
    exact = [p for p in points if p.get("name") == w]
    if exact:
        return [], exact
    labelled = [p for p in points if p.get("label") and str(p["label"]).strip().lower() == w.lower()]
    if labelled:
        return [], labelled
    by_number: list[dict] = []
    by_time: list[dict] = []
    if w.isdigit():
        n = int(w)
        if 1 <= n <= len(newest):
            by_number = [newest[n - 1]]
        if len(w) <= 2 and n <= 23:
            by_time = [p for p in points if _local_hour(p) == n]
    else:
        m = re.fullmatch(r"(\d{1,2}):(\d{2})(?::(\d{2}))?", w)
        if m:
            prefix = f"{int(m.group(1)):02d}:{m.group(2)}" + (f":{m.group(3)}" if m.group(3) else "")
            by_time = [p for p in points if _local_hms(p).startswith(prefix)]
    return by_number, by_time


def handle(points: list[dict], point: dict) -> str:
    """The shortest text `rewind` accepts that means exactly this save point (defect 3)."""
    newest = list(reversed(points))
    point = next((p for p in points if p.get("name") == point.get("name")), point)
    cands = []
    if point.get("label"):
        cands.append(str(point["label"]))
    hms = _local_hms(point)
    if hms:
        cands += [hms[:5], hms]
    if point in newest:
        cands.append(str(newest.index(point) + 1))
    for c in cands:
        num, tm = _match_points(points, c)
        if len(num) + len(tm) == 1 and (num or tm)[0].get("name") == point.get("name"):
            return c
    return str(point.get("name"))


def _point_line(points: list[dict], p: dict, number: int) -> str:
    label = f'  "{p["label"]}"' if p.get("label") else ""
    return f"  {number:>2}  {_when(p['at'])}  ({p['reason']}){label}"


# --- undo / redo ---------------------------------------------------------------------------


@dataclass
class _Prep:
    """What an undo/redo would do, from a dry run."""
    scope: str
    device: str
    key: str | None
    header: list[str]
    steps: list[str]
    also: list[str]
    plan_hash: str
    outcome: str                         # dry-run outcome: planned / nothing-to-do / refused...
    detail: str
    to: str | None                       # the state id the device should reach
    apply: Callable[[str | None], tuple] # expected hash -> (outcome, detail, extra lines, op_ids)
    removes_device: bool = False
    extra: dict = field(default_factory=dict)   # more intent fields


def _find_ios(state, key, name):
    for n, st in state.devices:
        if key and device_key(st.identity) == key:
            return n, st
    if not key:
        for n, st in state.devices:
            if n == name:
                return n, st
    return None, None


def _find_host(state, key, name):
    for n, st in getattr(state, "hosts", ()):
        if key and device_key(st.identity) == key:
            return n, st
    if not key:
        for n, st in getattr(state, "hosts", ()):
            if n == name:
                return n, st
    return None, None


def _ios_steps(p) -> list[str]:
    out = []
    for s in p.steps:
        where = " > ".join(s.parent)
        line = redact(s.line).replace("\n", " / ")
        out.append(f"  {(where + ': ') if where else ''}{line}" + (f"  (+{len(s.children)} lines)" if s.children else ""))
    return out


def _unknown(outcome: str, detail: str) -> bool:
    """A result that can't say whether the lab changed: reconciled by the next command."""
    return outcome == "failed" and ("could not read" in detail or "may or may not" in detail)


def _prep_ios(lab, store, state, entry, target_id, number, choice_also, t, verb="undo") -> _Prep | str:
    from .apply import RestoreRefused, restore, restore_ios
    device, key = entry.get("device"), entry.get("key")
    name, here = _find_ios(state, key, device)
    if here is None:
        if device in tuple(state.restarting):
            return f"{device} is restarting; try again when it has booted."
        return f"{device} isn't in the lab any more, so it can only come back with rewind."
    target = store.load(here.identity, target_id)
    when = _when(entry.get("at", ""))
    if verb == "undo":
        header = [f"Undo one change: only {name} is touched. {name} goes back to how it was just before {when}."]
    else:
        header = [f"Redo one change: only {name} is touched. {name} gets back the change from {when}."]
    src = f"ciscopktrewind {verb}"
    if hasattr(lab, "run"):
        def go(dry, expected):
            return restore_ios(lab, target, store, dry_run=dry, source=src, expected_plan_hash=expected,
                               also_reverts=choice_also, timeline=t)
    else:                                              # a 0.2-style lab: one device transport
        dev = lab.device(name)

        def go(dry, expected):
            try:
                return restore(dev, target, store, dry_run=dry, source=src, expected_plan_hash=expected,
                               also_reverts=())
            except RestoreRefused as exc:
                from .apply import RestoreResult
                return RestoreResult("refused-stale" if "changed" in str(exc) else "refused",
                                     None, (), None, None, str(exc))
    pre = go(True, None)
    also = list(pre.also) if hasattr(lab, "run") else list(_also_lines(choice_also, t))

    def apply(expected):
        r = go(False, expected)
        extra = [f"  rejected by the device: {redact(c.command)}" for c in r.rejected]
        outcome = "checked" if r.outcome in ("verified", "nothing-to-do") else r.outcome
        return outcome, r.detail, extra, list(r.op_ids)
    steps = _ios_steps(pre.plan) if pre.plan is not None and pre.outcome == "planned" else []
    return _Prep("ios", name, key or device_key(here.identity), header, steps, also, pre.plan_hash,
                 pre.outcome, pre.detail, target_id, apply)


def _also_lines(also, t) -> tuple[str, ...]:
    from .apply import also_takes_back
    return also_takes_back(also, t)


def _prep_facts(lab, store, state, entry, number, choice_also, t, verb="undo") -> _Prep | str:
    from . import facts as fm
    from .apply import redo as apply_redo
    from .apply import restore_facts
    device, key = entry.get("device"), entry.get("key")
    name, here = _find_host(state, key, device)
    if here is None:
        return f"{device} isn't in the lab any more, so it can only come back with rewind."
    when = _when(entry.get("at", ""))
    if verb == "undo":
        header = [f"Undo one change: only {name} is touched. Its settings go back to how they were just before {when}."]
        group = [entry] + [t[n - 1] for n in choice_also]
        keys = sorted({k for e in group for k in (e.get("keys") or ())})
        before = store.load(here.identity, entry["from"])
        after = store.load(here.identity, group[-1]["to"])
        changes = tuple(c for c in fm.diff(before.facts, after.facts)
                        if not keys or any(c.key == k or c.key.startswith(k + ".") for k in keys))

        def go(dry, expected):
            if changes:
                return restore_facts(lab, name, changes, store, key=key, dry_run=dry, expected_plan_hash=expected,
                                     also_reverts=choice_also, timeline=t)
            return restore_facts(lab, name, tuple(before.facts), store, key=key, keys=keys or None, dry_run=dry,
                                 expected_plan_hash=expected, also_reverts=choice_also, timeline=t)
        target_id = entry["from"]
    else:
        header = [f"Redo one change: only {name} is touched. It gets back the settings from {when}."]

        def go(dry, expected):
            return apply_redo(lab, entry, store, dry_run=dry, expected_plan_hash=expected)
        target_id = entry.get("to")
        keys = list(entry.get("keys") or ())
    pre = go(True, None)

    def apply(expected):
        r = go(False, expected)
        return r.outcome, r.detail, [], list(r.op_ids)
    return _Prep("facts", name, key or device_key(here.identity), header, [f"  {s}" for s in pre.steps],
                 list(pre.also), pre.plan_hash, pre.outcome, pre.detail, target_id, apply,
                 extra={"fact_keys": keys})


def _cables_of(topo, dkey) -> list[str]:
    if topo is None:
        return []
    names = {d.key: d.name for d in topo.devices}
    return [f"  with its cable: {names.get(lk.a_key, '?')} {lk.a_port} - {names.get(lk.b_key, '?')} {lk.b_port}"
            for lk in topo.links if dkey in (lk.a_key, lk.b_key)]


def _prep_topology(lab, store, state, entry, number, choice_also, t, verb="undo") -> _Prep | str:
    from . import topology as topo
    from .apply import apply_topology
    from .apply import redo as apply_redo
    op = entry.get("op") if isinstance(entry.get("op"), dict) else None
    if op is None:
        return "this canvas change wasn't recorded in enough detail to undo; use rewind instead."
    change = topo.TopoChange(**op)
    what = entry.get("summary") or topo.describe(change)
    when = _when(entry.get("at", ""))
    removes = (verb == "undo" and change.kind == "device-added")
    def own_cable(n: int) -> bool:                    # a cable of the added device: removed with it
        e = t[n - 1]
        o = e.get("op") if isinstance(e.get("op"), dict) else {}
        ends = {o.get(s, {}).get(k) for s in ("before", "after") for k in ("a_key", "b_key")}
        return (e.get("scope") == "topology" and str(o.get("kind", "")).startswith("link-")
                and change.device_key in ends)
    if verb == "undo" and choice_also and not (removes and all(own_cable(n) for n in choice_also)):
        later = choice_also[-1]
        return (f"change {later} on the canvas came after it and touches the same device or port. "
                f"Undo {later} first: ciscopktrewind undo {later}")
    if verb == "undo":
        header = [f"Undo one change on the canvas: {what} (from {when})."]

        def go(dry, expected):
            return apply_topology(lab, change, dry_run=dry, expected_plan_hash=expected)
    else:
        header = [f"Redo one change on the canvas: {what} (from {when})."]

        def go(dry, expected):
            return apply_redo(lab, entry, store, dry_run=dry, expected_plan_hash=expected)
    pre = go(True, None)
    steps = [f"  {s}" for s in pre.steps]
    if removes and pre.outcome == "planned":
        name = change.after.get("name") or entry.get("device") or "the device"
        steps = [f"  This removes {name} from the lab."] + _cables_of(getattr(state, "topology", None),
                                                                     change.device_key)

    def apply(expected):
        r = go(False, expected)
        return r.outcome, r.detail, [], list(r.op_ids)
    return _Prep("topology", entry.get("device") or "lab", change.device_key or None, header, steps,
                 list(pre.also), pre.plan_hash, pre.outcome, pre.detail, entry.get("from"), apply,
                 removes_device=removes, extra={"op": op})


def _prep(lab, store, state, entry, number, also, t, verb) -> _Prep | str:
    scope = entry.get("scope") or "ios"
    if scope == "facts":
        return _prep_facts(lab, store, state, entry, number, also, t, verb)
    if scope == "topology":
        return _prep_topology(lab, store, state, entry, number, also, t, verb)
    target = entry.get("from") if verb == "undo" else entry.get("to")
    return _prep_ios(lab, store, state, entry, target, number, also, t, verb)


def _intent(store, lab_id, action, *, device, key, targets, plan_hash, keys, **extra) -> str:
    op_id = uuid.uuid4().hex
    store.append_timeline(lab_id, {"at": utc_now(), "kind": "intent", "device": device, "key": key,
                                   "op_id": op_id, "action": action, "targets": list(targets),
                                   "plan_hash": plan_hash, "keys": list(keys), "ours": True, **extra})
    return op_id


def _abandon(store, lab_id, intent: dict, reason: str) -> None:
    store.append_timeline(lab_id, {"at": utc_now(), "kind": "abandoned", "device": intent.get("device"),
                                   "key": intent.get("key"), "op_id": intent.get("op_id"), "reason": reason,
                                   "ours": True})


def _end_entry(intent: dict, result: str) -> dict:
    """The undo/redo/rewind entry that closes `intent` (timeline.py's shapes)."""
    action = intent.get("action")
    kind = "undo" if action == "remove-device" else action
    e = {"at": utc_now(), "kind": kind, "device": intent.get("device"), "key": intent.get("key"),
         "op_id": intent.get("op_id"), "result": result, "keys": list(intent.get("keys") or ()),
         "ours": True}
    if kind == "undo":
        targets = intent.get("targets") or [None]
        e.update(undoes=targets[0], to=intent.get("to"), scope=intent.get("scope"))
    elif kind == "redo":
        e.update(redoes=intent.get("redoes"), to=intent.get("to"), scope=intent.get("scope"))
    elif kind == "rewind":
        e.update(to=intent.get("to"), kept=intent.get("kept"), device="lab",
                 summary=f"rewound the whole lab to {intent.get('when', intent.get('to'))}")
    return e


def _confirm_step(run: _Run, *, confirm: bool, plan_id: str | None, ask: Ask | None, ph: str, rerun: str,
                  question: str = "Type 'yes' to continue: ", strong: bool = False,
                  why_strong: str = "") -> tuple[str | None, Result | None]:
    """(the plan hash to bind the change to, or a Result to return now).
    `strong`: --yes alone isn't enough (a device removal, an old change): ask, or the plan id."""
    if plan_id:
        return plan_id.strip(), None
    if confirm and not strong:
        return ph, None
    if ask is not None:
        run.say(f"Plan {ph}.")
        if ask(question):
            return ph, None
        run.say("Cancelled: nothing was changed.")
        return None, run.done(codes.NEEDS_CONFIRM, {"plan_id": ph, "cancelled": True})
    if why_strong and confirm:
        run.say(why_strong)
    run.say(f"To go ahead with exactly this plan: {rerun} --plan {ph}")
    return None, run.done(codes.NEEDS_CONFIRM, {"plan_id": ph})


# --- reconcile (unknown outcomes, crashes mid-operation) -------------------------------------


def _reached(lab, store, lab_id, intent: dict) -> bool | None:
    """Did the operation behind an open intent finish? None: can't tell now."""
    from . import topology as topo
    from .apply import reversed_change
    from .plan import diff_is_empty
    from .verify import topology_reached
    action, scope = intent.get("action"), intent.get("scope") or "ios"
    if action == "rewind":
        copy = intent.get("copy")
        if not hasattr(lab, "active_file"):
            return None
        active = str(lab.active_file() or "")          # a TransportError means "can't tell now"
        if not copy:
            return False
        if not active:
            return None                                # unknown (never saved, or no answer): not "didn't finish"
        return os.path.normcase(os.path.abspath(active)) == os.path.normcase(os.path.abspath(copy))
    if action not in ("undo", "redo", "remove-device"):
        return False
    if scope == "topology":
        op = intent.get("op")
        if not isinstance(op, dict):
            return False
        change = topo.TopoChange(**op)
        state = _read(lab, tier="fast")
        if state.topology is None:
            return None
        if action == "redo":
            # A note the undo re-added has a new id: match the reversed change to the note now on
            # the canvas, exactly as apply does (else a removal that never ran reads as reached).
            from .apply import _resolve_note_id
            return topology_reached(_resolve_note_id(reversed_change(change), state.topology), state.topology)
        return topology_reached(change, state.topology)
    to = intent.get("to")
    if not to:
        return False
    if scope == "facts":
        keys = intent.get("fact_keys") or []
        state = _read(lab, tier="full")
        name, here = _find_host(state, intent.get("key"), intent.get("device"))
        if here is None:
            return False
        want = store.load(here.identity, to)

        def part(fs):
            return {k: v for k, v in _stable(fs) if not keys or any(k == p or k.startswith(p + ".") for p in keys)}
        return part(want.facts) == part(here.facts)
    state = _read(lab, tier="fast")
    name, here = _find_ios(state, intent.get("key"), intent.get("device"))
    if here is None:
        return None if intent.get("device") in tuple(state.restarting) else False
    want = store.load(here.identity, to)
    use = here.vlans is not None and bool(want.vlans)
    return diff_is_empty(here.config_text, want.config_text,
                         here.vlans if use else None, want.vlans if use else None)


def _reconcile(run: _Run, lab, store: SnapshotStore, lab_id: str) -> None:
    """Close every open intent: re-read the lab, then record what happened and say it."""
    t = store.timeline(lab_id)
    for n in tl.open_intents(t):
        intent = t[n - 1]
        action = "undo" if intent.get("action") == "remove-device" else intent.get("action") or "operation"
        started = _when(intent.get("at", ""))
        try:
            reached = _reached(lab, store, lab_id, intent)
        except TransportError:
            reached = None
        except (StoreError, KeyError, TypeError, ValueError):
            reached = False
        if reached is None:
            run.say(f"An earlier {action} (started {started}) never reported back; it will be checked again "
                    "when Packet Tracer can be read.")
            continue
        if reached:
            result = "checked"
            if action == "rewind":
                result = _check_rewind(store, lab_id, intent.get("point") or {}, _read(lab, tier="full"))[0]
            store.append_timeline(lab_id, _end_entry(intent, result))
            run.say(f"An earlier {action} (started {started}) did finish; it's recorded now"
                    + (" (checked)." if result == "checked" else f" ({result})."))
        else:
            _abandon(store, lab_id, intent, "didn't finish")
            device = intent.get("device")
            where = "the lab" if device in (None, "lab") else device
            run.say(f"An earlier {action} (started {started}) didn't finish, so it isn't counted. "
                    f"Check {where}; to go back further: ciscopktrewind rewind")


def _open_intents_note(store, lab_id) -> list[str]:
    t = store.timeline(lab_id)
    out = []
    for n in tl.open_intents(t):
        e = t[n - 1]
        action = "undo" if e.get("action") == "remove-device" else e.get("action")
        out.append(f"An {action} started at {_when(e.get('at', ''))} never reported back; the next undo, "
                   "redo or rewind checks it.")
    return out


# --- status ----------------------------------------------------------------------------------


def _lab_device_names(lab_factory=None) -> list[str]:
    """Connect to Packet Tracer and list the open lab's devices (for setup/status)."""
    if lab_factory is not None:
        lab, close = lab_factory()
        try:
            state = _read(lab)
            return [n for n, _ in state.devices] + [o[0] for o in state.others]
        finally:
            close()
    from .transports import pt_bridge
    sender = pt_bridge.connect()
    try:
        raw = sender("var n=ipc.network(),a=[];for(var i=0;i<n.getDeviceCount();i++){"
                     "var x=String(n.getDeviceAt(i).getName());if(x.indexOf('Power Distribution')!==0){a.push(x);}}"
                     "reportResult(JSON.stringify(a));", 15)
    finally:
        sender.close()
    if raw is None:
        raise TransportError("Packet Tracer didn't answer")
    try:
        names = json.loads(raw)
    except (ValueError, TypeError):
        # A PT_ERROR reply (or anything that isn't the list) used to crash status (defect m).
        raise TransportError("Packet Tracer answered with an error") from None
    if not isinstance(names, list):
        raise TransportError("Packet Tracer answered with an error")
    return [str(x) for x in names]


def status(*, out: Out | None = None, store=None, lab_factory=None, names: Callable[[], list[str]] | None = None,
           diagnose=None, running=None) -> Result:
    """Versions, connection, store and watcher.

    data: version, python (interpreter path), versions (lines from compat), connected (bool),
    devices (names), connect_error (str|None), store (path), private (bool|None), lab_id,
    watching (bool), watcher_pid, watching_since, not_watching_since, open_intents (int).
    Code: OK (even when not connected: status reports, it doesn't fail)."""
    run = _Run(out)
    from . import __version__, pt_setup
    store = _store(store)
    failure: list[Exception] = []

    def connect():
        try:
            return (names or (lambda: _lab_device_names(lab_factory)))()
        except Exception as exc:                   # noqa: BLE001 - status_report words it
            failure.append(exc)
            raise
    lines, rep = pt_setup.status_report(connect=connect, diagnose=diagnose, running=running)
    cut = next((i for i, ln in enumerate(lines) if ln.startswith("Connected:")), len(lines))
    versions = lines[1:cut]
    if failure and cut < len(lines):               # 0.2 wording first, then the staged cause and fix
        lines = lines[:cut] + [f"Connected: no ({redact(str(failure[0]))})."] + [lines[cut][len("Connected: no. "):]] \
            + lines[cut + 1:]
    run.say(f"ciscopktrewind {__version__}. Versions on this computer:", *versions, *lines[cut:])
    connected, devices = bool(rep["connected"]), rep["devices"]
    err = None if connected else rep["diagnosis"]
    privacy = {True: "privately", False: "in", None: "in"}[store.private]
    note = "" if store.private else "  (couldn't confirm it's private to your account on this system)"
    run.say(f"Snapshots are kept {privacy} {store.root}{note}")
    data = {"version": __version__, "python": sys.executable, "versions": versions, "connected": connected,
            "devices": devices, "connect_error": err, "store": str(store.root), "private": store.private,
            "lab_id": None, "watching": False, "watcher_pid": None, "watching_since": None,
            "not_watching_since": None, "open_intents": 0,
            "packet_tracer": rep["packet_tracer"], "using": rep["using"], "pt_updated": rep["pt_updated"]}
    try:
        cur = store.current_lab()
    except (StoreError, OSError):
        cur = None
    if cur:
        lab_id = cur["lab_id"]
        data["lab_id"] = lab_id
        warn, info = _watch_note(store, lab_id)
        data.update(info)
        if info["watching"]:
            run.say(f"Watching: yes (process {info['watcher_pid']}, since {info['watching_since']}). "
                    "Stop with: ciscopktrewind stop")
        elif warn:
            run.say(warn)
        with contextlib.suppress(StoreError, OSError):
            notes = _open_intents_note(store, lab_id)
            data["open_intents"] = len(notes)
            run.say(*notes)
    return run.done(codes.OK, data)


# --- history and log (no Packet Tracer needed) -------------------------------------------------


def _device_typo(names: list[str], want: str) -> str | None:
    low = [n.lower() for n in names]
    if want.lower() in low:
        return None
    close = difflib.get_close_matches(want.lower(), low, n=1, cutoff=0.6)
    if close:
        hint = names[low.index(close[0])]
        return f"No device named {want}. Did you mean {hint}?"
    return f"No device named {want}."


def _quoted(cmds):
    from .lab import _quoted as q
    return q(list(cmds))


def history(device: str | None = None, limit: int = 20, *, out: Out | None = None, store=None,
            lab_factory=None) -> Result:
    """Numbered changes in the lab, newest first (from the lab pointer: no PT needed).

    data: lab_id, entries [{n, at, when, kind, device, text, hint}] newest first (n is the
    number undo takes; savepoint rows have n None and a `handle` for rewind), damaged (int),
    watching, not_watching_since, open_intents (int).
    Codes: OK; NOTHING when nothing is recorded or no such device."""
    run = _Run(out)
    store = _store(store)

    def body():
        lab_id, linfo = _known_lab_info(store, lab_factory)
        if lab_id is None:
            run.say("No changes yet. Start watching with: ciscopktrewind start")
            return run.done(codes.NOTHING, {"lab_id": None, "entries": []})
        t = store.timeline(lab_id)
        damaged = store.timeline_damaged(lab_id)
        if device:
            names = tl._known_names(t)
            typo = _device_typo(names, device)
            if typo:
                fix = f" Try: ciscopktrewind history {_q(typo.split('Did you mean ')[1][:-1])}" \
                    if "Did you mean" in typo else ""
                run.say(typo + fix)
                return run.done(codes.NOTHING, {"lab_id": lab_id, "entries": []})
        open_ = set(tl.undoable(t, include_moves=True))
        replay_gone = tl.rewound(t)
        live = tl.live(t)
        undone = {n for n, e in enumerate(t, 1)
                  if e.get("kind") in ("change", "unwatched") and n not in live and n not in replay_gone
                  and not (e.get("ours") or e.get("via") == "ours")}
        try:
            redo_next = tl.choose_redo(t).number
        except tl.NothingToDo:
            redo_next = None
        try:
            points = store.checkpoints(lab_id)
        except (StoreError, OSError):
            points = []
        by_name = {p["name"]: p for p in points}
        rows: list[tuple[str, dict]] = []
        for n, e in enumerate(t, 1):
            if device and e.get("kind") != "damaged" and str(e.get("device", "")).lower() not in (device.lower(), "lab"):
                continue
            kind = e.get("kind")
            if kind == "damaged":
                row = {"n": n, "at": None, "when": "", "kind": kind, "device": None,
                       "text": "(damaged history line, skipped)", "hint": ""}
                rows.append((f"{n:>4}  {row['text']}", row))
                continue
            if kind in ("baseline", "intent"):
                continue
            row = {"n": n, "at": e.get("at"), "when": _when(e.get("at", "")), "kind": kind,
                   "device": e.get("device"), "text": "", "hint": ""}
            if kind == "savepoint":
                p = by_name.get(e.get("name"))
                h = handle(points, p) if p else _hhmm(e.get("at", ""))
                row.update(n=None, text=str(e.get("summary")), hint=f"rewind {h}", handle=h)
                rows.append((f"{'*':>4}  {_when(e.get('at', ''))}  {e.get('summary')}   [rewind {h}]", row))
                continue
            if kind == "rewind":
                text, hint = e.get("summary", "rewound"), ""
                if e.get("result", "checked") != "checked":
                    text += f" ({e.get('result')})"
            elif kind == "undo":
                text, hint = f"{e.get('device')}: undid change {e.get('undoes')} ({e.get('result', 'done')})", ""
                if n == redo_next:
                    hint = "redo"
            elif kind == "redo":
                text, hint = f"{e.get('device')}: redid what {e.get('redoes')} undid ({e.get('result', 'done')})", ""
            elif kind == "abandoned":
                text, hint = f"{e.get('device') or 'lab'}: an operation by ciscopktrewind didn't finish", ""
            else:
                text = f"{e.get('device')}: {e.get('summary', '')}"
                if e.get("via") == "cli" and e.get("typed"):
                    text += f" (you typed {_quoted(e['typed'])})"
                elif e.get("via") == "unknown":
                    text += " (cause unknown: some CLI text was lost)"
                elif e.get("via") == "outside":
                    text += " (changed outside the CLI tab)"
                elif e.get("via") == "reload":
                    text += " (loaded from startup-config by a reload)"
                op = e.get("op") if isinstance(e.get("op"), dict) else {}
                hint = (f"undo {n}" if n in open_ else "undone" if n in undone else "rewound" if n in replay_gone else
                        "by ciscopktrewind" if (e.get("ours") or e.get("via") == "ours") else
                        "rewind" if kind in ("added", "removed", "cable", "unwatched")
                        or op.get("kind") == "device-removed" else "")
            row.update(text=text, hint=hint)
            rows.append((f"{n:>4}  {_when(e.get('at', ''))}  {text}" + (f"   [{hint}]" if hint else ""), row))
        warn, info = _watch_note(store, lab_id)
        notes = _open_intents_note(store, lab_id)
        data = {"lab_id": lab_id, "damaged": damaged, "open_intents": len(notes),
                "watching": info["watching"], "not_watching_since": info["not_watching_since"],
                "lab_file": linfo.get("file"), "lab_verified": linfo.get("verified", True)}
        unverified = _unverified_note(linfo)
        if not rows:
            run.say("No changes yet. Start watching with: ciscopktrewind start")
            return run.done(codes.NOTHING if not t else codes.OK, {**data, "entries": []})
        shown = list(reversed(rows[-limit:] if limit else rows))
        run.say(*(text for text, _ in shown))
        if damaged:
            run.say(f"({damaged} damaged timeline line(s) skipped)")
        run.say(*notes)
        if warn:
            run.say(warn)
        if unverified:
            run.say(unverified)
        return run.done(codes.OK, {**data, "entries": [r for _, r in shown]})
    return _safely(run, body)


def log(device: str | None = None, limit: int = 40, output: bool = False, include_earlier: bool = False,
        *, out: Out | None = None, store=None, lab_factory=None) -> Result:
    """What was typed in the CLI tabs, oldest first (already redacted when stored; no PT needed).

    data: lab_id, rows (the printed lines), damaged (int). Codes: OK; NOTHING when empty."""
    run = _Run(out)
    store = _store(store)

    def body():
        lab_id, linfo = _known_lab_info(store, lab_factory)
        entries, damaged = (store.console_log(lab_id) if lab_id else ([], 0))
        if device:
            entries = [e for e in entries if str(e.get("device", "")).lower() == device.lower()]
        if not include_earlier:
            entries = [e for e in entries if not e.get("earlier")]
        rows: list[str] = []
        for e in entries:
            when = "before  " if e.get("earlier") else _when(e.get("at", ""))
            pad = " " * (len(when) + len(str(e.get("device"))) + 3)
            kind = e.get("kind")
            if kind == "cmd":
                rows.append(f"{when} {e.get('device')}: {e.get('prompt', '')}{e.get('text', '')}")
            elif kind == "gap":
                rows.append(f"{when} {e.get('device')}: [{e.get('text', 'some lines may be missing')}]")
            elif kind == "out" and (e.get("error") or output):
                for line in str(e.get("text", "")).splitlines():
                    if output or line.lstrip().startswith(("%", "^")):
                        rows.append(f"{pad}{line}")
        if not rows:
            run.say("Nothing to show (try --all or --output)." if entries else
                    "Nothing typed yet. The log fills while `ciscopktrewind start` is running.")
        shown = rows[-limit:] if limit else rows
        run.say(*shown)
        if damaged:
            run.say(f"({damaged} damaged log line(s) skipped)")
        warn, info = _watch_note(store, lab_id) if lab_id else (None, {"watching": False, "not_watching_since": None})
        if warn:
            run.say(warn)
        if _unverified_note(linfo):
            run.say(_unverified_note(linfo))
        return run.done(codes.OK if rows else codes.NOTHING,
                        {"lab_id": lab_id, "rows": shown, "damaged": damaged, "lab_file": linfo.get("file"),
                         "lab_verified": linfo.get("verified", True), "watching": info["watching"],
                         "not_watching_since": info["not_watching_since"]})
    return _safely(run, body)


# --- undo --------------------------------------------------------------------------------------


def _maybe_typed(e: dict) -> bool:
    """A change a person may have typed in a CLI tab: via "cli", or "unknown" (some CLI text was
    lost, so it might have been typed)."""
    return e.get("via") in ("cli", "unknown")


def _device_keys_for(t: list[dict], want: str) -> set[str]:
    """The device keys a name means, exactly as tl.choose_undo resolves it: the keys whose
    latest name is `want` (else any key that ever had it). Never by a historical display name."""
    latest: dict[str, str] = {}
    ever: set[str] = set()
    for e in t:
        if e.get("key") and isinstance(e.get("device"), str) and e["device"] != "lab" \
                and e.get("kind") in tl._DEVICE_KINDS:
            latest[e["key"]] = e["device"].lower()
            if e["device"].lower() == want:
                ever.add(e["key"])
    return {k for k, nm in latest.items() if nm == want} or ever


def _agent_pick(t: list[dict], target: str | None):
    """(Choice, None) or (None, refusal text). An agent never reverts a change typed in a CLI
    tab without its number (plan: agents vs students): not as the pick, and not as a later
    change the pick would take back too (also_reverts), by number, by device or bare."""
    def check(choice):
        typed = [m for m in choice.also_reverts if _maybe_typed(t[m - 1])]
        if typed:
            return None, (f"Undoing change {choice.number} would also take back change {typed[0]}, which a person "
                          f"typed in a CLI tab (or may have). An agent needs that number: "
                          f"ciscopktrewind undo {typed[0]}")
        return choice, None
    if target is not None and target.strip().isdigit():
        return check(tl.choose_undo(t, target))
    if target is not None:
        tl.choose_undo(t, target)                  # typos and "nothing to undo for X" first
        keys = _device_keys_for(t, target.strip().lower())
        cands = [n for n in tl.undoable(t)
                 if (t[n - 1].get("key") in keys if t[n - 1].get("key")
                     else str(t[n - 1].get("device", "")).lower() == target.strip().lower())]
    else:
        cands = tl.undoable(t)
    if not cands:
        raise tl.NothingToDo("nothing to undo")
    mine = [n for n in cands if not _maybe_typed(t[n - 1])]
    if not mine:
        n = cands[-1]
        return None, (f"Change {n} was typed in a CLI tab by a person (or may have been), so an agent undoes it "
                      f"only by its number: ciscopktrewind undo {n}")
    return check(tl.choose_undo(t, str(mine[-1])))


def undo(target: str | None = None, confirm: bool = False, plan_id: str | None = None, *, agent: bool = False,
         ask: Ask | None = None, out: Out | None = None, store=None, lab_factory=None) -> Result:
    """Undo one change: the latest (moves skipped), a device's latest, or change N.

    `agent`: a bare undo (or by device name) never takes back a change typed in a CLI tab;
    such a change needs its number (MCP and --json pass agent=True).

    data: action "undo", lab_id, change (int), device, scope ("ios"|"facts"|"topology"),
    also (ints), also_lines, steps, plan_id, outcome (apply's outcome, or "planned"),
    result ("checked" or the outcome), op_id, save_point, when; on refusal `reason`.
    Codes: OK checked; NEEDS_CONFIRM (plan_id given); NOTHING nothing to undo / nothing
    recorded / no such device; REFUSED rewind-only, stale, an agent asked for a typed change;
    BUSY; UNREACHABLE; FAILED didn't finish (or couldn't be told: reconciled next time)."""
    run = _Run(out)
    store = _store(store)
    return _with_last_point(store, run, _safely(run, lambda: _change_op(
        run, store, lab_factory, "undo", target=target, confirm=confirm, plan_id=plan_id, agent=agent, ask=ask)), out)


def redo(confirm: bool = False, plan_id: str | None = None, *, agent: bool = False, ask: Ask | None = None,
         out: Out | None = None, store=None, lab_factory=None) -> Result:
    """Bring back what the latest undo took back (if nothing has changed it since).

    data: action "redo", lab_id, undo (the undo entry's number), changes (ints), device,
    scope, steps, plan_id, outcome, result, op_id, save_point.
    Codes as undo; NOTHING when there's nothing to redo."""
    run = _Run(out)
    store = _store(store)
    return _with_last_point(store, run, _safely(run, lambda: _change_op(
        run, store, lab_factory, "redo", target=None, confirm=confirm, plan_id=plan_id, agent=agent, ask=ask)), out)


def _nothing_code(msg: str) -> int:
    return codes.REFUSED if "can't be undone" in msg else codes.NOTHING


def _sentence(msg: str) -> str:
    msg = msg[0].upper() + msg[1:] if msg else msg
    return msg if msg.endswith((".", "?", "!")) else msg + "."


def _change_op(run: _Run, store: SnapshotStore, lab_factory, verb: str, *, target, confirm, plan_id, agent, ask) -> Result:
    lab, close = (lab_factory or _connect_lab)()
    try:
        state = _read(lab, tier="full")
        root_existed = store.root.exists()
        lab_id = resolve_lab(store, state, lab)
        with store.lock(lab_id, "op"):
            _reconcile(run, lab, store, lab_id)
            t = store.timeline(lab_id)
            data: dict = {"action": verb, "lab_id": lab_id}
            if not any(e.get("kind") in _RECORD_KINDS for e in t):
                run.say(_nothing_recorded(store, root_existed))
                return run.done(codes.NOTHING, {**data, "reason": "nothing_recorded"})
            try:
                if verb == "undo":
                    if agent:
                        choice, refusal = _agent_pick(t, target)
                        if refusal:
                            run.say(refusal)
                            return run.done(codes.REFUSED, {**data, "reason": "typed_change_needs_number"})
                    else:
                        choice = tl.choose_undo(t, target)
                else:
                    choice = tl.choose_redo(t)
            except tl.NothingToDo as exc:
                msg = str(exc)
                text = _sentence(msg)
                if msg.startswith("No device named") and "Did you mean " in msg:
                    text += f" Try: ciscopktrewind undo {_q(msg.split('Did you mean ')[1].rstrip('?'))}"
                run.say(text)
                return run.done(_nothing_code(msg), {**data, "reason": msg})

            if verb == "undo":
                number, entry, also = choice.number, choice.entry, list(choice.also_reverts)
                targets = [number, *also]
            else:
                number = choice.number
                undo_entries = [choice.number, *choice.also_reverts]
                targets = _redo_targets(t, undo_entries)
                if not targets:
                    run.say("Nothing to redo.")
                    return run.done(codes.NOTHING, data)
                entry = dict(t[targets[-1] - 1])
                keys = sorted({k for n in targets for k in (t[n - 1].get("keys") or ())})
                if keys:
                    entry["keys"] = keys
                also = []
            data.update({"change" if verb == "undo" else "undo": number, "also": also,
                         "device": entry.get("device"), "scope": entry.get("scope") or "ios",
                         "when": _when(entry.get("at", ""))})
            if verb == "redo":
                data["changes"] = targets

            prep = _prep(lab, store, state, entry, number, also, t, verb)
            if isinstance(prep, str):
                run.say(_sentence(prep))
                return run.done(codes.REFUSED, {**data, "reason": prep})
            data.update(steps=prep.steps, also_lines=prep.also, plan_id=prep.plan_hash or None)

            if prep.outcome in ("refused", "refused-stale", "failed", "not-applied", "partial"):
                run.say(*prep.header)
                run.say(_sentence(prep.detail or "it can't be done now"))
                code = codes.FAILED if prep.outcome == "failed" else codes.REFUSED
                return run.done(code, {**data, "outcome": prep.outcome, "result": prep.outcome})

            run.say(*prep.header, *prep.also)
            if prep.outcome == "nothing-to-do":
                what = prep.device if prep.scope != "topology" else "The canvas"
                run.say(f"{what} is already back to that state." if verb == "undo" else
                        f"{what} already has that change.")
                expected = prep.plan_hash or None
            else:
                run.say(*prep.steps)
                warn, _info = _watch_note(store, lab_id)
                old = _ago(entry.get("at")) if verb == "undo" and (target is None or not str(target).strip().isdigit()) else None
                strong = prep.removes_device or bool(old)
                why = ""
                if old:
                    run.say(f"Change {number} is from {old}.")
                    why = f"It's from {old}, so --yes alone isn't enough."
                if prep.removes_device:
                    why = "Removing a device needs its own confirmation."
                rerun = f"ciscopktrewind {verb}" + (f" {number}" if verb == "undo" else "")
                question = ("Type 'yes' to remove it with its cables: " if prep.removes_device else
                            "Undo it anyway? Type 'yes' to continue: " if old else "Type 'yes' to continue: ")
                expected, stop = _confirm_step(run, confirm=confirm, plan_id=plan_id, ask=ask, ph=prep.plan_hash,
                                               rerun=rerun, question=question, strong=strong, why_strong=why)
                if stop is not None:
                    return Result(stop.code, _clean({**data, **stop.data}), stop.lines)
                if warn:
                    run.say(warn)
            return _apply_change(run, lab, store, lab_id, state, verb, prep, entry, number, targets, expected, data)
    finally:
        close()


def _redo_targets(t: list[dict], undo_entries: list[int]) -> list[int]:
    """The change numbers the given undo entries took back (intent targets, or `undoes`)."""
    intents = {e.get("op_id"): e for e in t if e.get("kind") == "intent" and e.get("op_id")}
    out: set[int] = set()
    for u in undo_entries:
        e = t[u - 1]
        i = intents.get(e.get("op_id")) if e.get("op_id") else None
        if i:
            out |= {x for x in i.get("targets") or () if isinstance(x, int)}
        if isinstance(e.get("undoes"), int):
            out.add(e["undoes"])
    return sorted(out)


def _apply_change(run, lab, store, lab_id, state, verb, prep: _Prep, entry, number, targets, expected, data) -> Result:
    if prep.outcome == "nothing-to-do":
        # Nothing to send: the device already is where the undo would put it. Recorded as done.
        keys = [prep.key] if prep.key else []
        extra = {"to": prep.to, "scope": prep.scope, **prep.extra}
        if verb == "redo":
            extra["redoes"] = number
        op_id = _intent(store, lab_id, verb, device=prep.device, key=prep.key, targets=targets,
                        plan_hash=prep.plan_hash, keys=keys, **extra)
        intent = {"action": verb, "device": prep.device, "key": prep.key, "op_id": op_id, "targets": targets,
                  "keys": keys, **extra}
        store.append_timeline(lab_id, _end_entry(intent, "checked"))
        run.say(_success(verb, prep, entry))
        return run.done(codes.OK, {**data, "outcome": "nothing-to-do", "result": "checked", "op_id": op_id})
    action = "remove-device" if prep.removes_device else verb
    keys = [prep.key] if prep.key else []
    extra = {"to": prep.to, "scope": prep.scope, **prep.extra}
    if verb == "redo":
        extra["redoes"] = number
    op_id = _intent(store, lab_id, action, device=prep.device, key=prep.key, targets=targets,
                    plan_hash=expected or prep.plan_hash, keys=keys, **extra)
    intent = {"action": action, "device": prep.device, "key": prep.key, "op_id": op_id, "targets": targets,
              "keys": keys, **extra}
    data["op_id"] = op_id
    point = None
    if store.has_space(MIN_FREE_BYTES):
        try:
            # The lab may have changed while the plan was shown or asked about: the save point's
            # manifest must describe the bytes it stores, so read again now (defect 5).
            state = _read(lab, tier="full")
            point = take_save_point(lab, store, lab_id, state, f"before {verb}")
            data["save_point"] = point["name"]
        except (TransportError, StoreError, OSError) as exc:
            if prep.removes_device:
                _abandon(store, lab_id, intent, "no save point")
                run.say(f"Couldn't take a save point first ({_err(exc)}), so the device wasn't removed. "
                        f"Try again: ciscopktrewind {verb} {number}")
                return run.done(codes.FAILED, {**data, "outcome": "not-applied", "result": "not-applied"})
            run.say(f"Couldn't take a save point first ({_err(exc)}); going on: "
                    f"{prep.device}'s own safety copy is kept.")
    elif prep.removes_device:
        _abandon(store, lab_id, intent, "no save point")
        run.say(f"The disk is nearly full, so no save point could be taken first, and the device wasn't removed. "
                f"Free some space, then try again: ciscopktrewind {verb} {number}")
        return run.done(codes.FAILED, {**data, "outcome": "not-applied", "result": "not-applied"})
    else:
        run.say(f"The disk is nearly full, so no save point was taken before this {verb}.")
    try:
        with _hold_interrupts(run):
            outcome, detail, extra_lines, op_ids = prep.apply(expected)
    except TransportError as exc:
        run.say(f"Packet Tracer stopped answering ({exc}). Whether it finished is checked by the next "
                "ciscopktrewind command.")
        return run.done(codes.FAILED, {**data, "outcome": "unknown", "result": "unknown"})
    if _unknown(outcome, detail):
        run.say(f"{verb.capitalize()} didn't finish cleanly: {detail}",
                "Whether it finished is checked by the next ciscopktrewind command.")
        return run.done(codes.FAILED, {**data, "outcome": "unknown", "result": "unknown"})
    ok = outcome in ("checked", "nothing-to-do")
    if ok and prep.scope == "facts" and prep.extra.get("fact_keys"):
        _facts_end_state(lab, store, intent)
    store.append_timeline(lab_id, _end_entry(intent, "checked" if ok else outcome))
    data.update(outcome=outcome, result="checked" if ok else outcome)
    if ok:
        run.say(_success(verb, prep, entry))
        return run.done(codes.OK, data)
    run.say(f"{verb.capitalize()} didn't finish cleanly: {detail}", *extra_lines)
    code = codes.REFUSED if outcome in ("refused", "refused-stale") else codes.FAILED
    return run.done(code, data)


def _facts_end_state(lab, store, intent: dict) -> None:
    """A settings undo/redo restores only some keys, so the device's whole facts differ from the
    saved `from`/`to` snapshot whenever other settings changed later. Record the state it really
    left (the whole facts as read now) as the end entry's `to`, so the watcher recognises the
    change as ours and doesn't file it as a person's. Best effort."""
    try:
        state = _read(lab, tier="full")
        name, here = _find_host(state, intent.get("key"), intent.get("device"))
        if here is None:
            return
        snap = new_snapshot(here.config_text, here.vlans or (), here.identity, source="after settings change",
                            facts=_stable(here.facts))
        store.save(snap)
        intent["to"] = snap.id
    except (TransportError, StoreError, OSError):
        return


def _err(exc: Exception) -> str:
    return disk_message(exc) if isinstance(exc, OSError) else str(exc)


def _success(verb: str, prep: _Prep, entry: dict) -> str:
    when = _when(entry.get("at", ""))
    if verb == "redo":
        if prep.scope == "topology":
            return f"The canvas has the change from {when} again (checked)."
        return f"{prep.device} has the change from {when} again (checked)."
    if prep.scope == "facts":
        return f"{prep.device}'s settings are back to how they were just before {when} (checked)."
    if prep.scope == "topology":
        return f"The canvas is back to how it was just before {when} (checked)."
    return f"{prep.device} is back to how it was just before {when} (checked)."


# --- save --------------------------------------------------------------------------------------


def save(name: str | None = None, *, out: Out | None = None, store=None, lab_factory=None) -> Result:
    """Take a save point of the whole lab now, optionally named.

    data: lab_id, name and point (the save point's id; `name` is shadowed by the envelope in --json, so use `point`), label, at, when, handle (what `rewind` takes).
    Codes: OK; USAGE for a bad or taken name; FAILED disk full; UNREACHABLE."""
    run = _Run(out)
    store = _store(store)
    label = name.strip() if isinstance(name, str) else None
    if label is not None:
        why = None
        if not label:
            why = "A save point name can't be empty."
        elif len(label) > 64:
            why = "A save point name is at most 64 characters; pick a shorter one."
        elif any(ord(c) < 32 or ord(c) == 127 for c in label):
            why = "A save point name can't contain control characters."
        elif re.fullmatch(r"\d+|\d{1,2}:\d{2}(:\d{2})?|\d{8}T\d{6}Z(-\d+)?", label):
            why = "A save point name can't look like a number or a time (rewind would mix them up)."
        elif any(redact(x) != x for x in (label, f"save point: whole lab (saved by you: {label})")):
            # Every printed handle goes through the redactor; a name it would cut (after words like
            # password, key, md5, community) could not be typed back into `rewind`.
            why = ("A save point name can't contain words that look like part of a secret (password, key, "
                   "md5, community, ...): they are hidden in output, so `rewind` couldn't find it again.")
        if why:
            run.say(why + ' Example: ciscopktrewind save --name "before vlans"')
            return run.done(codes.USAGE, {"reason": "bad_name"})

    def body():
        lab, close = (lab_factory or _connect_lab)()
        try:
            state = _read(lab, tier="full")
            lab_id = resolve_lab(store, state, lab)
            points = store.checkpoints(lab_id)
            if label and any(str(p.get("label") or "").lower() == label.lower() for p in points):
                run.say(f"There's already a save point named {_q(label)}. Pick another name, or rewind to it: "
                        f"ciscopktrewind rewind {_q(label)}")
                return run.done(codes.USAGE, {"lab_id": lab_id, "reason": "name_taken"})
            if not store.has_space(MIN_FREE_BYTES):
                run.say("The disk is nearly full, so no save point was taken. Free some space, then run: "
                        "ciscopktrewind save")
                return run.done(codes.FAILED, {"lab_id": lab_id, "reason": "disk_full"})
            m = take_save_point(lab, store, lab_id, state, "saved by you", label=label)
        finally:
            close()
        h = handle(store.checkpoints(lab_id), m)
        warn, info = _watch_note(store, lab_id)
        if warn:
            run.say(warn)
        run.say(f"Saved the whole lab at {_when(m['at'])}. Rewind to it any time with: ciscopktrewind rewind {_q(h)}")
        return run.done(codes.OK, {"lab_id": lab_id, "name": m["name"], "point": m["name"], "label": label,
                                   "at": m["at"], "when": _when(m["at"]), "handle": h,
                                   "watching": info["watching"], "not_watching_since": info["not_watching_since"]})
    return _with_last_point(store, run, _safely(run, body), out)


# --- rewind ------------------------------------------------------------------------------------


def _check_rewind(store: SnapshotStore, lab_id: str, point: dict, after) -> tuple[str, int, list[str]]:
    """(result, checks made, what differs). Every IOS config, host's settings, the canvas and
    the device list of the save point are compared (defect 24): never vacuous; nothing to
    compare is "unchecked"."""
    from . import facts as fm
    from . import topology as topo
    from .plan import diff_is_empty
    checks, bad = 0, []
    here = dict(after.devices)
    for name, sid in (point.get("devices") or {}).items():
        checks += 1
        st = here.get(name)
        if st is None:
            bad.append(f"{name} missing")
            continue
        try:
            snap = store.load(st.identity, sid)
            use = st.vlans is not None and bool(snap.vlans)
            if not diff_is_empty(st.config_text, snap.config_text, st.vlans if use else None,
                                 snap.vlans if use else None):
                bad.append(f"{name} config")
        except Exception:                              # noqa: BLE001 - unreadable counts as different
            bad.append(f"{name} config")
    hosts = {device_key(st.identity): (n, st) for n, st in getattr(after, "hosts", ())}
    saved_unread = point.get("facts_unread")
    for key, sid in (point.get("facts_ids") or {}).items():
        checks += 1
        n, st = hosts.get(key, (None, None))
        if st is None:
            bad.append("a PC or server missing")
            continue
        try:
            snap = store.load(st.identity, sid)
            skip = tuple(st.unread)
            if isinstance(saved_unread, dict) and key in saved_unread:
                skip += tuple(saved_unread[key] or ())
            elif not any(k.startswith("svc.") for k, _v in snap.facts):
                skip += ("svc.",)                      # an older save point: services weren't read then
            if fm.diff(tuple(snap.facts), _stable(st.facts), skip):
                bad.append(f"{n} settings")
        except Exception:                              # noqa: BLE001
            bad.append(f"{n} settings")
    if point.get("topo_id") and getattr(after, "topology", None) is not None:
        checks += 1
        try:
            saved = store.load_topology(lab_id, point["topo_id"])
            if topo.diff(saved, after.topology):
                bad.append("the canvas")
        except Exception:                              # noqa: BLE001
            bad.append("the canvas")
    expected = set(point.get("device_keys") or ())
    if expected:
        checks += 1
        missing = expected - set(_all_keys(after))
        if missing:
            bad.append(f"{len(missing)} device(s) missing")
    if checks == 0:
        return "unchecked", 0, []
    return ("checked" if not bad else "mismatch"), checks, bad


def _rewind_hash(point: dict, later: list[int]) -> str:
    blob = json.dumps({"v": 1, "point": point.get("name"), "sha": point.get("sha256"), "later": later},
                      sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def _later_changes(t: list[dict], point_name: str) -> list[int]:
    at = next((i for i, e in enumerate(t) if e.get("kind") == "savepoint" and e.get("name") == point_name), None)
    if at is None:
        raise StoreError("that save point has no entry in the history (an earlier save was cut short), so "
                         "rewind can't tell which changes came after it. Pick another save point: ciscopktrewind rewind")
    live = tl.live(t)
    gone = tl.rewound(t)
    out = []
    for n in range(at + 2, len(t) + 1):
        e = t[n - 1]
        kind = e.get("kind")
        if kind not in _EFFECT_KINDS or e.get("ours") or e.get("via") == "ours":
            continue
        if kind in ("change", "unwatched") and n not in live:
            continue
        if n in gone:
            continue
        out.append(n)
    return out


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


def _wrong_lab(point: dict, state, active: str) -> str | None:
    """Why this save point belongs to another lab, or None."""
    theirs = point.get("active_file") or ""
    if theirs and active and _stem(theirs) != _stem(active):
        return (f"That save point is from another lab file ({_basename(theirs)}); the open lab is "
                f"{_basename(active)}. Open that file in Packet Tracer to rewind it, or pick a save "
                "point of this lab: ciscopktrewind rewind")
    keys = set(point.get("device_keys") or ())
    now = set(_all_keys(state))
    if keys and now and not (keys & now):
        return ("That save point is from a lab with none of these devices, so rewinding to it would replace "
                "your lab with another one. Pick a save point of this lab: ciscopktrewind rewind")
    return None


def _write_copy(store: SnapshotStore, lab_id: str, data: bytes, active: str, when_text: str) -> tuple[Path, str | None]:
    """Write the rewind copy next to the lab file; if that can't be written (OneDrive,
    Controlled Folder Access, a long path...), in a private folder. (path, note or None)."""
    tag = when_text[:5].replace(":", "-")
    stem = (_base(active) or "lab") if active else "lab"
    folders = []
    if active:
        folders.append(Path(active).parent)
    private = store.lab_dir(lab_id) / "rewound"
    folders.append(private)
    last_exc: Exception | None = None
    for folder in folders:
        try:
            folder.mkdir(parents=True, exist_ok=True)
            copy = folder / f"{stem} (rewound to {tag}).pkt"
            n = 2
            while copy.exists():
                copy = folder / f"{stem} (rewound to {tag}) {n}.pkt"
                n += 1
            if sys.platform == "win32" and len(str(copy)) > 250:
                raise OSError("the path is too long")
            fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            note = None
            if folder == private:
                if active:
                    why = disk_message(last_exc) if isinstance(last_exc, OSError) else str(last_exc)
                    note = (f"Couldn't write next to your lab ({why}), so the copy is in {folder}. It lives in "
                            "ciscopktrewind's history folder: use File > Save As to keep it somewhere else, "
                            "because `forget` deletes that folder.")
                else:
                    note = (f"Your lab was never saved, so the copy is in {folder}. It lives in ciscopktrewind's "
                            "history folder: use File > Save As to keep it somewhere else, because `forget` "
                            "deletes that folder.")
            return copy, note
        except OSError as exc:
            last_exc = exc
    raise last_exc or OSError("couldn't write the rewind copy")


def rewind(when: str | None = None, confirm: bool = False, plan_id: str | None = None, *, ask: Ask | None = None,
           out: Out | None = None, store=None, lab_factory=None) -> Result:
    """Without `when`: list the save points. With it (a number from the list, a time like
    18:14, a save point name or its id): take the whole lab back to it, as a copy file.

    data (list): action "rewind", lab_id, save_points [{n, name, at, when, reason, label, handle}].
    data (rewind): action, lab_id, to (save point id), handle, later (change numbers that go),
    plan_id, op_id, kept (the "before rewind" save point), opened (file name), copy (path),
    result ("checked"|"mismatch"|"unchecked"), checks (int), mismatched (labels).
    data (ambiguous): action, lab_id, reason "ambiguous", matches [{handle, when, reason}].
    Codes: OK; NEEDS_CONFIRM (plan_id); NOTHING no save points / none at that time; USAGE
    ambiguous; REFUSED activity file, another lab's save point, disk full, lab changed;
    FAILED mismatch or unchecked; BUSY; UNREACHABLE."""
    run = _Run(out)
    store = _store(store)
    return _with_last_point(store, run, _safely(run, lambda: _rewind(run, store, lab_factory, when, confirm,
                                                                    plan_id, ask)), out)


def _open_refused(exc: Exception) -> bool:
    """PTLab.open_file's two definite answers (pt.py: "...too late and did nothing", "couldn't
    open the file"), as opposed to no answer, where the file may or may not have opened."""
    text = str(exc)
    return "did nothing" in text or "couldn't open the file" in text


def _rewind(run: _Run, store, lab_factory, when, confirm, plan_id, ask) -> Result:
    lab, close = (lab_factory or _connect_lab)()
    try:
        state = _read(lab, tier="full")
        lab_id = resolve_lab(store, state, lab)
        data: dict = {"action": "rewind", "lab_id": lab_id}
        points = store.checkpoints(lab_id)
        if not points:
            run.say("No save points yet. They're taken by `ciscopktrewind start`, or now with: ciscopktrewind save")
            return run.done(codes.NOTHING, data)
        newest = list(reversed(points))
        if when is None:
            run.say("Save points (newest first):")
            listed = []
            for i, p in enumerate(newest, 1):
                run.say(_point_line(points, p, i))
                listed.append({"n": i, "name": p["name"], "at": p["at"], "when": _when(p["at"]),
                               "reason": p.get("reason"), "label": p.get("label"), "handle": handle(points, p)})
            warn, info = _watch_note(store, lab_id)
            if warn:
                run.say(warn)
            run.say(f"Rewind with: ciscopktrewind rewind {_q(handle(points, points[-1]))}   (or a number)")  # last: scripts read it
            return run.done(codes.OK, {**data, "save_points": listed, "watching": info["watching"],
                                       "not_watching_since": info["not_watching_since"]})
        by_number, by_time = _match_points(points, when)
        if by_number and by_time and (by_time != by_number):
            p = by_number[0]
            run.say(f"\"{when}\" could mean two things, so nothing was changed:",
                    f"  save point {when}: {_when(p['at'])} ({p['reason']})  -> ciscopktrewind rewind {_q(handle(points, p))}")
            for q in by_time:
                run.say(f"  the save point at {_when(q['at'])} ({q['reason']})  -> ciscopktrewind rewind {_q(handle(points, q))}")
            return run.done(codes.USAGE, {**data, "reason": "ambiguous", "matches": [
                {"handle": handle(points, x), "when": _when(x["at"]), "reason": x.get("reason")}
                for x in by_number + by_time]})
        found = by_number or by_time
        if len(found) > 1:
            run.say(f"{len(found)} save points match {when}, so nothing was changed. Pick one:")
            for q in sorted(found, key=lambda x: x["at"], reverse=True):
                run.say(f"  {_when(q['at'])}  ({q['reason']})  -> ciscopktrewind rewind {_q(handle(points, q))}")
            return run.done(codes.USAGE, {**data, "reason": "ambiguous", "matches": [
                {"handle": handle(points, x), "when": _when(x["at"]), "reason": x.get("reason")} for x in found]})
        if not found:
            run.say(f"No save point at {when}. List them with: ciscopktrewind rewind")
            return run.done(codes.NOTHING, {**data, "reason": "not_found"})
        point = found[0]
        h = handle(points, point)
        data.update(to=point["name"], handle=h)
        whentext = _when(point["at"])

        active = _active_file(lab)
        why = _wrong_lab(point, state, active)
        if why:
            run.say(why)
            return run.done(codes.REFUSED, {**data, "reason": "another_lab"})
        activity = None
        if hasattr(lab, "modes"):
            try:
                activity = lab.modes().get("activity")
            except TransportError:
                activity = None
        if activity or active.lower().endswith(".pka"):
            run.say("This is a Packet Tracer activity (.pka). Rewinding opens a copy of the lab, which would lose "
                    "the activity's instructions and scoring, so rewind is off for activities. Undo still works: "
                    "ciscopktrewind undo")
            return run.done(codes.REFUSED, {**data, "reason": "activity"})

        with store.lock(lab_id, "op"):
            _reconcile(run, lab, store, lab_id)
            t = store.timeline(lab_id)
            later = _later_changes(t, point["name"])
            snapshot_bytes = store.checkpoint_bytes(lab_id, point["name"])   # refuses a file that doesn't match
            ph = _rewind_hash(point, later)
            data.update(later=later, plan_id=ph)
            run.say(f"Rewind the whole lab to {whentext}.")
            if later:
                shown = "; ".join(f"{t[n - 1].get('device')}: {t[n - 1].get('summary')}" for n in later[:3])
                run.say(f"These {len(later)} later change(s) will also go: {shown}" + (" ..." if len(later) > 3 else ""))
            run.say("Your lab as it is now is kept as a save point first, so this can be rewound too.")
            warn, info = _watch_note(store, lab_id)
            data.update(watching=info["watching"], not_watching_since=info["not_watching_since"])
            if warn:
                run.say(warn)
            expected, stop = _confirm_step(run, confirm=confirm, plan_id=plan_id, ask=ask, ph=ph,
                                           rerun=f"ciscopktrewind rewind {_q(h)}")
            if stop is not None:
                return Result(stop.code, _clean({**data, **stop.data}), stop.lines)
            if expected != ph:
                run.say("The lab's history changed since that plan was shown, so nothing was changed. "
                        f"Run it again: ciscopktrewind rewind {_q(h)}")
                return run.done(codes.REFUSED, {**data, "reason": "lab_changed"})
            if not store.has_space(MIN_FREE_BYTES + len(snapshot_bytes)):
                run.say("The disk is nearly full: rewinding now would lose your current lab without a save point. "
                        "Free some space, then run rewind again.")
                return run.done(codes.REFUSED, {**data, "reason": "disk_full"})
            # The lab may have been edited while the plan was shown or asked about: the kept save
            # point's manifest must describe the bytes it stores (defect 24), so read it again.
            state = _read(lab, tier="full")
            now_point = take_save_point(lab, store, lab_id, state, "before rewind")
            data["kept"] = now_point["name"]
            copy, note = _write_copy(store, lab_id, snapshot_bytes, active, _local_hms(point) or whentext)
            data["copy"] = str(copy)
            keys = sorted(set(_all_keys(state)) | set(point.get("device_keys") or ()))
            op_id = _intent(store, lab_id, "rewind", device="lab", key=None, targets=later, plan_hash=ph, keys=keys,
                            to=point["name"], kept=now_point["name"], copy=str(copy), when=whentext,
                            point={k: point.get(k) for k in ("name", "devices", "facts_ids", "topo_id", "device_keys",
                                                                "facts_unread")})
            data["op_id"] = op_id
            intent = {"action": "rewind", "device": "lab", "key": None, "op_id": op_id, "keys": keys,
                      "to": point["name"], "kept": now_point["name"], "when": whentext}
            if note:
                run.say(note)
            try:
                with _hold_interrupts(run):
                    opened = lab.open_file(str(copy))
                    after = _read(lab, tier="full")
            except TransportError as exc:
                if _open_refused(exc):
                    # Packet Tracer said it did not open it (or got the request too late and did
                    # nothing): nothing changed, so close the intent and remove the copy now.
                    _abandon(store, lab_id, intent, "the copy was not opened")
                    with contextlib.suppress(OSError):
                        Path(copy).unlink()
                    run.say(f"Packet Tracer did not open the copy ({exc}), so nothing was changed and your lab "
                            f"is as it was. Try again: ciscopktrewind rewind {_q(h)}")
                    return run.done(codes.FAILED, {**data, "result": "not-applied", "outcome": "not-applied"})
                run.say(f"Packet Tracer stopped answering while opening the copy ({exc}). Whether it opened is "
                        "checked by the next ciscopktrewind command.")
                return run.done(codes.FAILED, {**data, "result": "unknown"})
            result, checks, bad = _check_rewind(store, lab_id, point, after)
            store.append_timeline(lab_id, _end_entry(intent, result))
            data.update(opened=Path(opened).name, result=result, checks=checks, mismatched=bad)
            if result == "checked":
                status_text = "checked"
            elif result == "unchecked":
                status_text = "not checked: this save point has nothing to compare against"
            else:
                status_text = f"only {checks - len(bad)} of {checks} checks match; different: {', '.join(bad[:5])}"
            run.say(f"The lab is back to {whentext} ({status_text}). It's open as \"{Path(opened).name}\"; "
                    f"your original file is untouched.")
            return run.done(codes.OK if result == "checked" else codes.FAILED, data)
    finally:
        close()


# --- start (watching) --------------------------------------------------------------------------


@contextlib.contextmanager
def _sigterm_as_interrupt():
    """`stop` sends SIGTERM: leave the watch loop the same way Ctrl+C does."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "SIGTERM"):
        yield
        return

    def handler(signum, frame):
        raise KeyboardInterrupt
    try:
        old = signal.signal(signal.SIGTERM, handler)
    except (ValueError, OSError):
        yield
        return
    try:
        yield
    finally:
        with contextlib.suppress(ValueError, OSError):
            signal.signal(signal.SIGTERM, old)


def start(*, interval: float = 1.0, max_polls: int = 0, save_quiet: float = 30.0, save_every: float = 300.0,
          log: bool = True, out: Out | None = None, store=None, lab_factory=None,
          sleep: Callable[[float], None] = time.sleep) -> Result:
    """Watch every device in the open lab until Ctrl+C (or `stop`, or max_polls).

    One watcher per lab (the "watch" lock): a second start says "Already watching this lab
    (since 18:02)" and exits OK. A failed read, save point or step never stops watching.
    data: lab_id, polls, already (bool), switched_to (lab ids, when another lab was opened).
    Codes: OK; UNREACHABLE when the first read fails."""
    run = _Run(out, keep=out is None)
    store = _store(store)
    return _safely(run, lambda: _start(run, store, lab_factory, interval, max_polls, save_quiet, save_every,
                                       log, sleep))


def _start(run, store, lab_factory, interval, max_polls, save_quiet, save_every, log, sleep) -> Result:
    from .lab import Watcher
    lab, close = (lab_factory or _connect_lab)()
    stack = contextlib.ExitStack()
    data: dict = {"lab_id": None, "polls": 0, "already": False, "switched_to": []}
    try:
        state = _read(lab, console=log, startup=True, tier="full")
        lab_id = resolve_lab(store, state, lab)
        data["lab_id"] = lab_id
        try:
            handle_ = stack.enter_context(store.lock(lab_id, "watch"))
        except BusyError as exc:
            run.say(f"Already watching this lab (since {_hhmm(exc.holder.get('started'))}). "
                    "Stop it with: ciscopktrewind stop")
            return run.done(codes.OK, {**data, "already": True})
        active = _active_file(lab)
        store.set_current_lab(lab_id, active or None, os.getpid())
        with contextlib.suppress(BusyError):
            with store.lock(lab_id, "op"):
                _reconcile(run, lab, store, lab_id)
        watcher = Watcher(store, lab_id, log=log, interval=interval)
        point_said = [False]

        def save_point(reason: str) -> bool:
            if watcher.low_space:
                return False
            try:
                # A fast-tier poll has no server services; a manifest built from it would make
                # rewind's full-tier check report a mismatch. Save points describe a full read.
                full = state if getattr(state, "tier", "full") == "full" else _read(lab, tier="full")
                take_save_point(lab, store, lab_id, full, reason)
                point_said[0] = False
                return True
            except (TransportError, StoreError, OSError) as exc:    # defect 2: never stops watching
                if not point_said[0]:
                    point_said[0] = True
                    run.say(f"{_when(utc_now())} Couldn't take a save point ({_err(exc)}); still watching.")
                return False

        run.say(*watcher.poll(state))
        taken = save_point("at start")
        tail = ("\nEverything typed in the CLI tabs is logged (passwords hidden): ciscopktrewind log" if log else "")
        run.say(("Save point taken. " if taken else "")
                + "Leave this window open. Undo a change any time with: ciscopktrewind undo" + tail)
        polls, failing = 1, False
        last_change, last_point, pending = 0.0, time.monotonic(), False
        last_beat = time.monotonic()
        with _sigterm_as_interrupt():
            try:
                while max_polls == 0 or polls < max_polls:
                    sleep(interval)
                    polls += 1
                    data["polls"] = polls
                    if time.monotonic() - last_beat >= HEARTBEAT_EVERY:
                        last_beat = time.monotonic()
                        with contextlib.suppress(StoreError, OSError):
                            store.heartbeat(lab_id)
                    if handle_.lost:
                        run.say("Another ciscopktrewind took over watching this lab, so this one stops.")
                        break
                    try:
                        state = _read(lab, console=log, startup=watcher.startup_wanted(), tier=watcher.tier_wanted())
                    except TransportError as exc:
                        watcher.read_failed(str(exc))
                        if not failing:
                            run.say(f"Can't read the lab right now ({exc}); trying again.")
                        failing = True
                        continue
                    if failing:
                        run.say("Reading the lab again.")
                    failing = False
                    lines = watcher.poll(state)
                    run.say(*lines)
                    if watcher.next_lab_id and watcher.next_lab_id != lab_id:
                        new_id = watcher.next_lab_id
                        stack.close()
                        stack = contextlib.ExitStack()
                        try:
                            handle_ = stack.enter_context(store.lock(new_id, "watch"))
                        except BusyError:
                            run.say("Another ciscopktrewind is already watching that lab, so this one stops.")
                            break
                        lab_id = new_id
                        data["switched_to"].append(new_id)
                        with contextlib.suppress(StoreError, OSError):     # a full disk mustn't end the watch
                            store.set_current_lab(lab_id, _active_file(lab) or None, os.getpid())
                        watcher = Watcher(store, lab_id, log=log, interval=interval)
                        run.say(*watcher.poll(state))
                        save_point("at start")
                        last_point, pending = time.monotonic(), False
                        continue
                    now = time.monotonic()
                    if lines:
                        last_change, pending = now, True
                    # A save point once things settle: 30 s after the last change, at most every 5 min.
                    if pending and now - last_change >= save_quiet and now - last_point >= save_every:
                        save_point("after changes")
                        last_point, pending = now, False
            except KeyboardInterrupt:
                run.say("\nStopped. Your history is kept: ciscopktrewind history")
        return run.done(codes.OK, {**data, "lab_id": lab_id})
    finally:
        stack.close()
        close()


def start_background(*, interval: float = 1.0, log: bool = True, out: Out | None = None, store=None,
                     lab_factory=None, popen=None, wait: float = 20.0) -> Result:
    """`start --background`: a detached watcher (daemon.py) whose messages go to
    <store>/labs/<lab>/watch.log.

    data: lab_id, pid, log_file, already (bool). Codes: OK; FAILED if it didn't start."""
    from . import daemon
    run = _Run(out)
    store = _store(store)

    def body():
        lab, close = (lab_factory or _connect_lab)()
        try:
            state = _read(lab)
            lab_id = resolve_lab(store, state, lab)
            active = _active_file(lab)
        finally:
            close()
        holder = store.lock_holder(lab_id, "watch")
        if holder:
            run.say(f"Already watching this lab (since {_hhmm(holder.get('started'))}). "
                    "Stop it with: ciscopktrewind stop")
            return run.done(codes.OK, {"lab_id": lab_id, "pid": holder.get("pid"), "log_file": None,
                                       "already": True})
        store.set_current_lab(lab_id, active or None, None)
        log_file = store.lab_dir(lab_id) / "watch.log"
        env = dict(os.environ, CISCOPKTREWIND_HOME=str(store.root.resolve()))
        proc = daemon.spawn(daemon.command(interval, log_file, no_log=not log), log_file, env=env,
                            **({"popen": popen} if popen else {}))

        def _started(holder: dict) -> Result:
            pid = holder.get("pid") or proc.pid
            run.say(f"Watching in the background (process {pid}). You can close this window.",
                    f"Its messages go to {log_file}",
                    "Stop it with: ciscopktrewind stop")
            return run.done(codes.OK, {"lab_id": lab_id, "pid": pid, "log_file": str(log_file), "already": False})

        def mine() -> bool:
            # Any live holder is the watcher we just started (none held the lock a moment ago). On
            # Windows a venv launcher's pid is not the pid that takes the lock.
            return store.lock_holder(lab_id, "watch") is not None
        if not daemon.wait_until(mine, wait, alive=lambda: proc.poll() is None):
            holder = store.lock_holder(lab_id, "watch")
            if holder:                                  # it took the lock at the last moment
                return _started(holder)
            if proc.poll() is None:                     # still reading the lab (Packet Tracer can stall)
                run.say(f"The background watcher (process {proc.pid}) is still starting; Packet Tracer is slow "
                        f"to answer. Check in a minute with: ciscopktrewind status. Its messages go to {log_file}")
                return run.done(codes.OK, {"lab_id": lab_id, "pid": proc.pid, "log_file": str(log_file),
                                           "already": False, "starting": True})
            run.say("The background watcher stopped right away. Its last messages:",
                    *(f"  {ln}" for ln in daemon.tail(log_file)))
            return run.done(codes.FAILED, {"lab_id": lab_id, "pid": proc.pid, "log_file": str(log_file),
                                           "already": False})
        return _started(store.lock_holder(lab_id, "watch") or {"pid": proc.pid})
    return _safely(run, body)


# --- forget, stop, setup -------------------------------------------------------------------------


def forget(confirm: bool = False, *, ask: Ask | None = None, out: Out | None = None, store=None,
           lab_factory=None) -> Result:
    """Delete everything recorded for the current lab (timeline, log, save points, devices
    only it knows).

    data: lab_id, deleted (bool), devices (int removed), changes (int), save_points (int).
    Codes: OK; NEEDS_CONFIRM; NOTHING when nothing is recorded; BUSY while watched/changed."""
    run = _Run(out)
    store = _store(store)

    def body():
        lab_id, linfo = _known_lab_info(store, lab_factory)
        if lab_id is None:
            run.say(_nothing_recorded(store))
            return run.done(codes.NOTHING, {"lab_id": None, "deleted": False})
        t = store.timeline(lab_id)
        changes = sum(1 for e in t if e.get("kind") == "change")
        points = len(store.checkpoints(lab_id))
        data = {"lab_id": lab_id, "changes": changes, "save_points": points, "deleted": False, "devices": 0,
                "lab_file": linfo.get("file"), "lab_verified": linfo.get("verified", True)}
        which = f"this lab ({linfo['file']})" if linfo.get("file") else "this lab"
        run.say(f"This deletes everything recorded for {which}: {changes} change(s) and {points} save point(s). "
                "It can't be undone.")
        if _unverified_note(linfo):
            run.say(_unverified_note(linfo))
        rewound = _rewound_copies(store, lab_id)
        if rewound:
            run.say(f"It also deletes {len(rewound)} rewound lab file(s) kept in its history folder "
                    f"({rewound[0].parent}). Use File > Save As in Packet Tracer to keep one first.")
            data["rewound_copies"] = len(rewound)
        if not confirm:
            if ask is None or not ask("Type 'yes' to delete it: "):
                if ask is None:
                    run.say("To delete it: ciscopktrewind forget --yes")
                else:
                    run.say("Cancelled: nothing was deleted.")
                return run.done(codes.NEEDS_CONFIRM, data)
        try:
            r = store.forget(lab_id)
        except BusyError:
            run.say("This lab is being watched or changed right now. Stop it first: ciscopktrewind stop")
            return run.done(codes.BUSY, data)
        run.say(f"Forgot this lab: its history and save points are deleted ({r['devices']} device history(ies) too).")
        return run.done(codes.OK, {**data, "deleted": bool(r["lab"]), "devices": r["devices"]})
    return _safely(run, body)


def _rewound_copies(store: SnapshotStore, lab_id: str) -> list[Path]:
    """Rewind copies that had to be written into the store (the lab's own folder wasn't writable)."""
    try:
        folder = store.lab_dir(lab_id) / "rewound"
        return sorted(p for p in folder.glob("*.pkt")) if folder.is_dir() else []
    except (StoreError, OSError):
        return []


def _process_command(pid: int) -> str | None:
    """The command line of process `pid` (POSIX `ps`; Windows: the process's own command line),
    or None when it can't be told."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    if sys.platform == "win32":
        return _windows_command_line(pid)
    import subprocess
    try:
        # -ww: never cut the line at the terminal width (procps truncates when not on a tty, which
        # would hide the "start" of a watcher run from a long virtualenv path).
        r = subprocess.run(["ps", "-ww", "-p", str(pid), "-o", "command="], capture_output=True, text=True,
                           timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() or None


def _windows_command_line(pid: int) -> str | None:
    """Windows has no `ps`: ask the kernel for the command line (NtQueryInformationProcess,
    ProcessCommandLineInformation, Windows 8.1+; needs only PROCESS_QUERY_LIMITED_INFORMATION).
    None when it can't be read (no such process, access denied, an exited process)."""
    try:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)   # type: ignore[attr-defined]
        ntdll = ctypes.WinDLL("ntdll")                              # type: ignore[attr-defined]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        query = ntdll.NtQueryInformationProcess
        query.restype = ctypes.c_long                               # NTSTATUS: < 0 is an error
        query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                          ctypes.POINTER(wintypes.ULONG)]

        class _UnicodeString(ctypes.Structure):
            _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                        ("Buffer", ctypes.c_void_p)]

        handle = kernel32.OpenProcess(0x1000, False, pid)           # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            size = wintypes.ULONG(0)
            query(handle, 60, None, 0, ctypes.byref(size))          # 60: ProcessCommandLineInformation
            if size.value < ctypes.sizeof(_UnicodeString):
                return None
            buf = ctypes.create_string_buffer(size.value)
            if query(handle, 60, buf, size.value, ctypes.byref(size)) < 0:
                return None
            us = _UnicodeString.from_buffer(buf)
            if not us.Buffer or not us.Length:
                return None
            return ctypes.wstring_at(us.Buffer, us.Length // 2).strip() or None
        finally:
            kernel32.CloseHandle(handle)
    except Exception:                           # noqa: BLE001 - no ctypes/ntdll: can't tell
        return None


def _watcher_identity(store: SnapshotStore, lab_id: str, pid) -> bool | None:
    """True: `pid` is a ciscopktrewind watcher. False: it is not (the lock is a leftover whose
    pid was reused). None: can't tell, and the lock's heartbeat is fresh or unknown."""
    cmd = _process_command(pid)
    if cmd is not None:
        # `python -m ciscopktrewind start ...` or the `ciscopktrewind start ...` script. A folder
        # that merely contains the name (a virtualenv) must not count.
        # Top-level options (`ciscopktrewind --json start`) may sit before the subcommand.
        # On Windows a script launcher's path is quoted: "C:\...\Scripts\ciscopktrewind.exe" start.
        return bool(re.search(r"(-m\s+ciscopktrewind(\.daemon)?|ciscopktrewind(\.exe)?\"?)(\s+-\S+)*\s+start\b",
                              cmd, re.I))
    # The command line can't be read. A stale heartbeat alone proves nothing (the laptop may just
    # have woken from sleep), so only a pid that no longer exists marks the lock as a leftover.
    # store._pid_alive never uses os.kill on Windows (there it would terminate the process).
    from .store import _pid_alive
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 and _pid_alive(pid) is False:
        return False
    return None


def stop(*, out: Out | None = None, store=None, timeout: float = 10.0) -> Result:
    """Stop the background watcher of the current lab (found by its watch lock).

    data: lab_id, pid, stopped (bool). Codes: OK; NOTHING when nothing is watching; FAILED."""
    from . import daemon
    run = _Run(out)
    store = _store(store)

    def body():
        cur = store.current_lab()
        if not cur:
            run.say("Nothing is watching (no lab has been watched yet).")
            return run.done(codes.NOTHING, {"lab_id": None, "pid": None, "stopped": False})
        lab_id = cur["lab_id"]
        holder = store.lock_holder(lab_id, "watch")
        if not holder:
            run.say("Nothing is watching this lab.")
            return run.done(codes.NOTHING, {"lab_id": lab_id, "pid": None, "stopped": False})
        pid = holder.get("pid")
        from .store import _host
        # A lock written on another computer (shared store): its pid means nothing here, so "no such
        # process" or "some other program" says nothing about that watcher, and its lock is kept.
        # Only a pid that IS a ciscopktrewind watcher here counts (the hostname may just have changed).
        local = not holder.get("host") or holder.get("host") == _host()
        verdict = _watcher_identity(store, lab_id, pid)
        if verdict is False and not local:
            verdict = None
        if verdict is False:
            # A leftover lock: the pid now belongs to some other program. Never signal it.
            with contextlib.suppress(OSError):
                (store.lab_dir(lab_id) / "locks" / "watch.lock").unlink()
            run.say("Nothing is watching this lab: the watcher ended without cleaning up, and its process "
                    f"number ({pid}) now belongs to another program, which was left alone. Start again with: "
                    "ciscopktrewind start --background")
            return run.done(codes.NOTHING, {"lab_id": lab_id, "pid": pid, "stopped": False, "reason": "stale_lock"})
        if verdict is not True and holder.get("host") and holder.get("host") != _host():
            run.say(f"It's watching from another computer ({holder.get('host')}); stop it there.")
            return run.done(codes.FAILED, {"lab_id": lab_id, "pid": pid, "stopped": False})
        ok = daemon.terminate(pid, lambda: store.lock_holder(lab_id, "watch") is None, timeout=timeout)
        if ok:
            run.say(f"Stopped watching (process {pid}). Your history is kept: ciscopktrewind history")
            return run.done(codes.OK, {"lab_id": lab_id, "pid": pid, "stopped": True})
        run.say(f"Couldn't stop process {pid}. Close it from the task manager, then run: ciscopktrewind status")
        return run.done(codes.FAILED, {"lab_id": lab_id, "pid": pid, "stopped": False})
    return _safely(run, body)


def setup(assume_yes: bool = False, repair: bool = False, *, ask: Ask | None = None, out: Out | None = None,
          file: str | None = None, diagnose=None, running=None) -> Result:
    """`setup` (pt_setup.setup), its lines collected. data: {}. Codes: OK or FAILED.
    `file`: a .pts downloaded by hand."""
    from . import pt_setup
    run = _Run(out)
    rc = pt_setup.setup(out=run.say, ask=ask or (lambda q: False), connect=_lab_device_names,
                        assume_yes=assume_yes, repair=repair, check=lambda installs: pt_setup.findings(installs),
                        file=file, diagnose=diagnose, running=running)
    return run.done(codes.OK if rc == 0 else codes.FAILED, {})
