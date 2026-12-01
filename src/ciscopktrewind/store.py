"""Snapshot store: private, content-addressed, append-only history.

Layout under the root (default: ~/.local/state/ciscopktrewind, never the working dir):

    .ciscopktrewind-store                           marker: this directory is ours
    devices/<device-key>/device.json            identity, latest hostname
    devices/<device-key>/snapshots/<id>.json    one file per distinct state
    devices/<device-key>/history.jsonl          every time a state was seen, in order
    labs/<lab-id>/lab.json                      device keys and names of a lab
    labs/<lab-id>/timeline.jsonl                what happened, in order (timeline.py)
    labs/<lab-id>/console/<YYYYMMDD>.jsonl      typed commands, redacted (console.py)
    labs/<lab-id>/console/cursor.json           where the console log stands
    labs/<lab-id>/checkpoints/<name>.pkt|.json  save points and their manifests
    labs/<lab-id>/topology/<topo-id>.json       canvas documents (0.3), content-addressed
    labs/<lab-id>/locks/<kind>.lock             "watch" / "op" lock (0.3), see `lock`
    current-lab.json                            the lab pointer (0.3), see `set_current_lab`
    privacy.json                                Windows: did making the root private work (0.3)

<device-key> is derived from model + serial (a renamed router is the same device);
<id> is `normalize.snapshot_digest`: `state_digest` for a snapshot without facts
(format 1, the 0.1/0.2 id, unchanged), a domain-tagged digest over the state and
the facts otherwise (format 2, an id that can never equal a format-1 id). Ids are
hex, and ids coming from outside are validated before they touch a path, so
nothing a user types can escape the root.

A newer file format this version can't read is never overwritten: only a file of a
known format that fails its checksum (or isn't valid JSON at all) is repaired.

Directories are 0700 and files 0600: snapshots hold password hashes, stored raw
because a restore must type them back. Symlinks are refused everywhere in the
store. Each snapshot file carries a checksum over all of its fields, and every
load re-checks it and the id. That catches corruption and careless edits; it does
NOT stop someone who can write to your home directory, who could rewrite a file
and its checksum together.

On Windows, file modes are not enforced: the store relies on the user profile's
own permissions there, tightened once with icacls; the result is kept in
privacy.json so `status` can report it on later runs. Readers retry briefly when
Windows refuses a read because a writer holds its (mandatory) lock.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import re
import secrets as _secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from .model import DeviceIdentity, Facts, Snapshot, VlanEntry
from .normalize import facts_json, snapshot_digest
from .parse import ConfigParseError
from .redact import REDACTED
from .redact import redact as _redact
from .transports import TopoDevice, TopoLink, TopoNote, Topology

APP = "ciscopktrewind"
MARKER = ".ciscopktrewind-store"
MIN_PREFIX = 6
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PREFIX = re.compile(r"^[0-9a-f]{%d,64}$" % MIN_PREFIX)
_LAB_ID = re.compile(r"^[0-9a-f]{16}$")
_CHECKPOINT = re.compile(r"^\d{8}T\d{6}Z(-\d+)?$")
_DEVICE_KEY = re.compile(r"^[0-9a-f]{32}$")
_POSIX = sys.platform != "win32"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)        # Windows: no CRLF translation on an os.open fd
_BAD_FILE = (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError, ConfigParseError)
_FORMATS = (1, 2)                          # snapshot file formats this version reads

POINTER = "current-lab.json"
POINTER_LOCK = POINTER + ".lock"
PRIVACY = "privacy.json"
HEARTBEAT_STALE = 15.0                     # seconds without a heartbeat: an "op" lock is stale,
                                           # and the pointer no longer says "watching"
LOCK_BEAT = 5.0                            # how often a held lock refreshes its heartbeat
LOCK_KINDS = ("watch", "op")
CLOCK_SKEW = 60.0                          # a lock stamped this far in the future is a crash, not skew
WATCH_REUSED_PID_STALE = 900.0             # Windows only: a live-pid watch lock silent this long is a reused pid
OP_LOCAL_STALE = 120.0                     # same host, live pid: an "op" lock survives a clock jump
PROTECTED_REASONS = ("at start", "saved by you")   # save points the normal pruning never removes
KEEP_AT_START = 10                         # ... except "at start" points: only the newest 10 stay
_HELD_TOKENS: set[str] = set()             # tokens of the locks this process holds right now


class StoreError(Exception):
    """A store operation can't be done (bad id, missing snapshot, unsafe path...)."""


class CorruptSnapshotError(StoreError):
    """A stored file doesn't match its own id, checksum or device."""


class UnknownFormatError(CorruptSnapshotError):
    """A stored file was written by a newer version (a format this one can't read).
    It is never overwritten."""


class BusyError(StoreError):
    """Someone else holds the lab's lock. `holder`: pid, started, kind, host (no secrets)."""

    def __init__(self, holder: dict):
        self.holder = dict(holder)
        what = "watching this lab" if holder.get("kind") == "watch" else "changing this lab"
        since = str(holder.get("started", ""))
        super().__init__(f"another ciscopktrewind is {what} (process {holder.get('pid')}"
                         + (f", since {since}" if since else "") + ")")


@dataclass(frozen=True)
class HistoryEntry:
    snapshot_id: str
    taken_at: str
    source: str
    origin: str


def default_root() -> Path:
    """$CISCOPKTREWIND_HOME (must be absolute); else on Windows %LOCALAPPDATA%\\ciscopktrewind;
    else $XDG_STATE_HOME/ciscopktrewind (ignored if relative, as the XDG spec says);
    else ~/.local/state/ciscopktrewind."""
    home = os.environ.get("CISCOPKTREWIND_HOME")
    if home:
        if not os.path.isabs(home):
            raise StoreError("CISCOPKTREWIND_HOME must be an absolute path")
        return Path(home)
    local = os.environ.get("LOCALAPPDATA")
    if sys.platform == "win32" and local and os.path.isabs(local):
        return Path(local) / APP
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg and os.path.isabs(xdg):
        return Path(xdg) / APP
    return Path.home() / ".local" / "state" / APP


def new_snapshot(
    config_text: str,
    vlans,
    identity: DeviceIdentity,
    source: str,
    origin: Literal["captured", "imported"] = "captured",
    taken_at: str | None = None,
    facts: Facts = (),
) -> Snapshot:
    """A snapshot with its id. With `facts` (sorted here) it's a format-2 snapshot."""
    vl = tuple(sorted(vlans, key=lambda v: (v.number, v.name)))
    fs = tuple(sorted(((k, v) for k, v in facts), key=lambda kv: kv[0]))
    return Snapshot(
        id=snapshot_digest(config_text, vl, fs),
        config_text=config_text,
        vlans=vl,
        identity=identity,
        source=source,
        origin=origin,
        taken_at=taken_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        facts=fs,
    )


def device_key(identity: DeviceIdentity) -> str:
    return hashlib.sha256(f"{identity.model}\0{identity.serial}".encode()).hexdigest()[:32]


class SnapshotStore:
    def __init__(self, root: str | os.PathLike | None = None):
        self.root = Path(root) if root is not None else default_root()
        # Windows: None = not verified; the result of making the root private is kept on disk.
        self.private: bool | None = True if _POSIX else self._read_privacy()

    # -- writing -------------------------------------------------------------

    def save(self, snapshot: Snapshot) -> bool:
        """Store a snapshot and record it in the device's history.
        Returns True if the state's file was (re)written.

        Format 1 without facts (the 0.1/0.2 file, same id), format 2 with facts. An
        existing file in a format this version can't read raises UnknownFormatError
        and is left alone; a damaged file of a known format is rewritten."""
        _check_facts(snapshot.facts)
        if snapshot.id != snapshot_digest(snapshot.config_text, snapshot.vlans, snapshot.facts):
            raise StoreError("snapshot id doesn't match its content")
        ddir = self._device_dir(snapshot.identity, create=True)
        sdir = self._private_dir(ddir / "snapshots")
        path = sdir / f"{snapshot.id}.json"
        written = True
        if path.exists() or path.is_symlink():
            try:
                self.load(snapshot.identity, snapshot.id)
                written = False
                if _POSIX:
                    os.chmod(path, 0o600, follow_symlinks=False)
            except UnknownFormatError:
                raise                                   # a newer version's file: never overwrite
            except CorruptSnapshotError:
                pass                                    # damaged: rewrite it below
        if written:
            self._write_atomic(path, json.dumps(_to_json(snapshot), sort_keys=True, indent=1))
        self._write_atomic(ddir / "device.json", json.dumps(_identity_json(snapshot.identity), sort_keys=True))
        entry = {"snapshot_id": snapshot.id, "taken_at": snapshot.taken_at,
                 "source": snapshot.source, "origin": snapshot.origin}
        self._append(ddir / "history.jsonl", json.dumps(entry, sort_keys=True) + "\n")
        return written

    def import_text(self, config_text: str, vlans, identity: DeviceIdentity, source: str) -> Snapshot:
        """Store config text that didn't come from reading a device (a paste, a file)."""
        snap = new_snapshot(config_text, vlans, identity, source=source, origin="imported")
        self.save(snap)
        return snap

    # -- reading -------------------------------------------------------------

    def load(self, identity: DeviceIdentity, snapshot_id: str) -> Snapshot:
        if not isinstance(snapshot_id, str) or not _HEX64.match(snapshot_id):
            raise StoreError("not a snapshot id")
        path = self._device_dir(identity) / "snapshots" / f"{snapshot_id}.json"
        self._refuse_symlinks(path)
        if not path.is_file():
            raise StoreError("no such snapshot for this device")
        try:
            data = json.loads(_read_bytes(path).decode("utf-8"))
            if isinstance(data, dict) and _unknown_format(data.get("format")):
                raise UnknownFormatError("this snapshot was saved by a newer ciscopktrewind; update to read it")
            snap = _from_json(data)
            ok = (snap.id == snapshot_id
                  and data["checksum"] == _checksum(data)
                  and snapshot_digest(snap.config_text, snap.vlans, snap.facts) == snapshot_id)
        except _BAD_FILE as exc:
            raise CorruptSnapshotError(f"unreadable snapshot file ({type(exc).__name__})") from None
        if not ok:
            raise CorruptSnapshotError("snapshot file doesn't match its id or checksum")
        if device_key(snap.identity) != device_key(identity):
            raise CorruptSnapshotError("snapshot belongs to a different device")
        return snap

    def history(self, identity: DeviceIdentity) -> list[HistoryEntry]:
        path = self._device_dir(identity) / "history.jsonl"
        self._refuse_symlinks(path)
        if not path.is_file():
            return []
        lines = _read_bytes(path).split(b"\n")
        # The last element is "" after a final newline, or a line torn by a crash
        # mid-write; either way it isn't a complete entry. A damaged line is skipped
        # (0.3): one bad line must not hide a device's whole history.
        out = []
        for line in lines[:-1]:
            if not line.strip():
                continue
            try:
                d = json.loads(line.decode("utf-8"))
                if not (isinstance(d, dict) and isinstance(d.get("snapshot_id"), str)
                        and _HEX64.match(d["snapshot_id"])
                        and all(isinstance(d.get(k), str) for k in ("taken_at", "source", "origin"))):
                    raise ValueError("bad entry")
                out.append(HistoryEntry(d["snapshot_id"], d["taken_at"], d["source"], d["origin"]))
            except (*_BAD_FILE, RecursionError):
                continue
        return out

    def latest(self, identity: DeviceIdentity) -> Snapshot | None:
        """The most recent state, with the time, source and origin of its latest sighting."""
        hist = self.history(identity)
        if not hist:
            return None
        last = hist[-1]
        snap = self.load(identity, last.snapshot_id)
        return dataclasses.replace(snap, taken_at=last.taken_at, source=last.source, origin=last.origin)

    def resolve(self, identity: DeviceIdentity, prefix: str) -> str:
        """Full id from a short prefix (at least MIN_PREFIX hex chars, unambiguous)."""
        if not isinstance(prefix, str) or not _PREFIX.match(prefix):
            raise StoreError(f"a snapshot id is at least {MIN_PREFIX} lowercase hex characters")
        sdir = self._device_dir(identity) / "snapshots"
        self._refuse_symlinks(sdir)
        matches = [p.stem for p in sdir.glob("*.json") if _HEX64.match(p.stem) and p.stem.startswith(prefix)] \
            if sdir.is_dir() else []
        if len(matches) != 1:
            raise StoreError("no snapshot with that id" if not matches else "id prefix is ambiguous; use more characters")
        return matches[0]

    def export(self, identity: DeviceIdentity, snapshot_id: str, redact: bool = True) -> str:
        """Config text to share or read; secrets hidden unless `redact=False`.
        Facts (format 2) follow as comment lines; secret facts, and facts this version
        doesn't know, show as <redacted>."""
        snap = self.load(identity, snapshot_id)
        text = snap.config_text if snap.config_text.endswith("\n") else snap.config_text + "\n"
        if snap.facts and not snap.config_text:
            text = ""
        if snap.vlans:
            text += "! ciscopktrewind: VLAN table (not part of running-config on this device)\n"
            text += "".join(f"!   vlan {v.number} {v.name}\n" for v in snap.vlans)
        if snap.facts:
            text += "! ciscopktrewind: settings (not part of running-config)\n"
            for key, value in snap.facts:
                shown = REDACTED if redact and _secret_fact(key) else json.dumps(value, ensure_ascii=True)
                text += f"!   {key} = {shown}\n"
        return _redact(text) if redact else text

    # -- labs and their timeline --------------------------------------------

    def lab_for(self, device_keys: list[str], names: list[str], create: bool = True) -> str:
        """The id of the stored lab these devices belong to, creating it if new.

        A lab is the same lab when at least half of its known devices are present,
        so adding or deleting a device doesn't start a new history.
        `create=False` (read-only commands): only look, write nothing.
        """
        keys = sorted(set(device_keys))
        labs = self._private_dir(self._claimed() / "labs") if create else self.root / "labs"
        best, best_overlap = None, 0.0
        for d in sorted(labs.iterdir()) if labs.is_dir() else []:
            if not (_LAB_ID.match(d.name) and (d / "lab.json").is_file()):
                continue
            try:
                known = set(json.loads(_read_bytes(d / "lab.json").decode("utf-8"))["device_keys"])
            except (OSError, ValueError, KeyError, TypeError, UnicodeDecodeError):
                continue
            overlap = len(known & set(keys)) / max(len(known), 1)
            if overlap >= 0.5 and overlap > best_overlap:
                best, best_overlap = d.name, overlap
        lab_id = best or hashlib.sha256("\0".join(keys).encode()).hexdigest()[:16]
        if not create:
            return lab_id
        ldir = self._private_dir(labs / lab_id)
        self._write_atomic(ldir / "lab.json", json.dumps({"device_keys": keys, "names": sorted(names)}, sort_keys=True))
        return lab_id

    def lab_dir(self, lab_id: str) -> Path:
        if not _LAB_ID.match(lab_id):
            raise StoreError("not a lab id")
        return self.root / "labs" / lab_id

    def _lab_write_dir(self, lab_id: str) -> Path:
        """A lab's directory, for writing: the root is claimed first, like every write."""
        path = self.lab_dir(lab_id)
        self._claimed()
        return self._private_dir(self._private_dir(path.parent) / lab_id)

    def append_timeline(self, lab_id: str, entry: dict) -> None:
        ldir = self._lab_write_dir(lab_id)
        self._append(ldir / "timeline.jsonl", json.dumps(entry, sort_keys=True) + "\n")

    def timeline(self, lab_id: str) -> list[dict]:
        """Entries in order. Never raises on a damaged line: it stays in place as a
        {"kind": "damaged"} placeholder, so every later entry keeps its number (and is
        counted by `timeline_damaged`). A torn last line (crash mid-write) is ignored,
        not damage."""
        return self._read_timeline(lab_id)[0]

    def timeline_damaged(self, lab_id: str) -> int:
        """How many complete timeline lines couldn't be read (kept by `timeline` as
        {"kind": "damaged"} placeholders)."""
        return self._read_timeline(lab_id)[1]

    def _read_timeline(self, lab_id: str) -> tuple[list[dict], int]:
        path = self.lab_dir(lab_id) / "timeline.jsonl"
        self._refuse_symlinks(path)
        if not path.is_file():
            return [], 0
        lines = _read_bytes(path).split(b"\n")
        out, damaged = [], 0
        for line in lines[:-1]:                 # the last element is "" or a torn line
            if not line.strip():
                continue
            try:
                entry = json.loads(line.decode("utf-8"))
                if not isinstance(entry, dict):
                    raise ValueError
                out.append(entry)
            except (ValueError, RecursionError):   # ValueError includes UnicodeDecodeError
                damaged += 1
                out.append({"kind": "damaged"})     # keeps every later entry's number
        return out, damaged

    # -- console log (already redacted by console.py) --------------------------

    def append_console(self, lab_id: str, entries: list[dict]) -> None:
        """Append log entries (dicts with "at" and "device") to that day's file."""
        if not entries:
            return
        cdir = self._private_dir(self._lab_write_dir(lab_id) / "console")
        by_day: dict[str, list[str]] = {}
        for e in entries:
            day = str(e.get("at", ""))[:10].replace("-", "")
            if not re.fullmatch(r"\d{8}", day):
                raise StoreError(f"bad log time {e.get('at')!r}")
            by_day.setdefault(day, []).append(json.dumps(e, sort_keys=True) + "\n")
        for day, lines in sorted(by_day.items()):
            self._append(cdir / f"{day}.jsonl", "".join(lines))

    def console_log(self, lab_id: str) -> tuple[list[dict], int]:
        """(entries oldest first, number of damaged lines skipped). Never raises on bad
        lines: the log must never block a snapshot, an undo or a rewind."""
        cdir = self.lab_dir(lab_id) / "console"
        self._refuse_symlinks(cdir)
        if not cdir.is_dir():
            return [], 0
        out, damaged = [], 0
        for path in sorted(cdir.glob("[0-9]" * 8 + ".jsonl")):
            self._refuse_symlinks(path)
            lines = _read_bytes(path).split(b"\n")
            for n, line in enumerate(lines):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line.decode("utf-8"))
                    if not isinstance(entry, dict) or not isinstance(entry.get("at"), str):
                        raise ValueError
                    out.append(entry)
                except ValueError:                      # includes UnicodeDecodeError
                    if n < len(lines) - 1:              # a torn last line is not damage
                        damaged += 1
        return out, damaged

    def console_cursor(self, lab_id: str) -> dict:
        """Per device, where the log stands (hashes only, see console.py)."""
        path = self.lab_dir(lab_id) / "console" / "cursor.json"
        self._refuse_symlinks(path)
        try:
            data = json.loads(_read_bytes(path).decode("utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def save_console_cursor(self, lab_id: str, cursor: dict) -> None:
        cdir = self._private_dir(self._lab_write_dir(lab_id) / "console")
        self._write_atomic(cdir / "cursor.json", json.dumps(cursor, sort_keys=True))

    # -- whole-lab save points (for rewind) ----------------------------------

    def save_checkpoint(self, lab_id: str, data: bytes, *, reason: str, at: str,
                        devices: dict[str, str], label: str | None = None, keep: int = 20,
                        active_file: str | None = None, device_keys=None,
                        facts_ids: dict[str, str] | None = None, topo_id: str | None = None) -> dict:
        """Store a .pkt the lab saved of itself, with a manifest; prune old ones.

        The name comes from `at` (20261201T101409Z, then -1, -2... in the same second)
        and is claimed atomically, so two save points never overwrite each other.
        Manifest keys: name, at, reason, sha256, size, devices (name -> snapshot id),
        and since 0.3 label, active_file, device_keys (sorted), facts_ids (device key ->
        snapshot id), topo_id. Older manifests lack the 0.3 keys: read them with .get().
        "at start", "saved by you" and labelled save points are never pruned."""
        if not data:
            raise StoreError("empty save point")
        label = _check_label(label)
        if topo_id is not None and not (isinstance(topo_id, str) and _HEX64.match(topo_id)):
            raise StoreError("not a topology id")
        base = at.replace("-", "").replace(":", "") if isinstance(at, str) else ""   # 20261201T101409Z
        if not _CHECKPOINT.match(base):
            raise StoreError(f"bad save point time {at!r}")
        cdir = self._private_dir(self._lab_write_dir(lab_id) / "checkpoints")
        name = self._claim_checkpoint_name(cdir, base)
        manifest = {"name": name, "at": at, "reason": reason, "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data), "devices": dict(sorted(devices.items())),
                    "label": label, "active_file": active_file,
                    "device_keys": sorted(set(device_keys or ())),
                    "facts_ids": dict(sorted((facts_ids or {}).items())), "topo_id": topo_id}
        try:
            self._write_atomic_bytes(cdir / f"{name}.pkt", data)
            self._write_atomic(cdir / f"{name}.json", json.dumps(manifest, sort_keys=True))
        except BaseException:
            for ext in (".pkt", ".json"):
                with contextlib.suppress(OSError):
                    (cdir / f"{name}{ext}").unlink()
            raise
        self._prune_checkpoints(cdir, keep)
        return manifest

    def _claim_checkpoint_name(self, cdir: Path, base: str) -> str:
        """Create an empty <name>.pkt with O_EXCL: the first free name is ours alone."""
        for n in range(10000):
            name = base if n == 0 else f"{base}-{n}"
            if (cdir / f"{name}.json").exists():
                continue
            try:
                fd = os.open(cdir / f"{name}.pkt", os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
            except FileExistsError:
                continue
            os.close(fd)
            return name
        raise StoreError("too many save points in one second")

    def checkpoints(self, lab_id: str) -> list[dict]:
        """Save points, oldest first; unreadable manifests are skipped."""
        cdir = self.lab_dir(lab_id) / "checkpoints"
        self._refuse_symlinks(cdir)
        out = []
        for m in sorted(cdir.glob("*.json")) if cdir.is_dir() else []:
            try:
                d = json.loads(_read_bytes(m).decode("utf-8"))
                if _CHECKPOINT.match(d["name"]) and (cdir / f"{d['name']}.pkt").is_file():
                    out.append(d)
            except (OSError, ValueError, KeyError, TypeError, UnicodeDecodeError):
                continue
        return sorted(out, key=lambda d: d["at"])

    def checkpoint_bytes(self, lab_id: str, name: str) -> bytes:
        """The save point's file, only if it still matches its manifest's fingerprint."""
        if not _CHECKPOINT.match(name):
            raise StoreError("not a save point name")
        cdir = self.lab_dir(lab_id) / "checkpoints"
        self._refuse_symlinks(cdir / f"{name}.pkt")
        try:
            manifest = json.loads(_read_bytes(cdir / f"{name}.json").decode("utf-8"))
            data = _read_bytes(cdir / f"{name}.pkt")
        except (OSError, ValueError, UnicodeDecodeError):
            raise StoreError("save point is missing or unreadable") from None
        if hashlib.sha256(data).hexdigest() != manifest.get("sha256"):
            raise CorruptSnapshotError("save point file doesn't match its fingerprint")
        return data

    def _prune_checkpoints(self, cdir: Path, keep: int) -> None:
        """Among the save points that may go: keep the newest `keep`, plus the newest one
        of every older hour. "at start", "saved by you" and labelled ones always stay."""
        kinds = {p.stem: self._protected(cdir, p.stem) for p in cdir.glob("*.pkt") if _CHECKPOINT.match(p.stem)}
        at_start = sorted(n for n, k in kinds.items() if k == "at start")
        for n in at_start[:-KEEP_AT_START]:                    # one per `start`: cap them
            self._drop_checkpoint(cdir, n)
        names = sorted(n for n, k in kinds.items() if not k)
        older = names[:-keep] if keep > 0 else names           # the newest `keep` always stay
        newest_of_hour = {}
        for n in names:
            newest_of_hour[n[:11]] = n                         # 20261201T10 -> newest in that hour
        for n in older:
            if newest_of_hour[n[:11]] != n:
                self._drop_checkpoint(cdir, n)

    @staticmethod
    def _drop_checkpoint(cdir: Path, name: str) -> None:
        """Best effort: a save point that can't be removed now (Windows: someone has it
        open) is left for the next prune; it never fails the save that triggered this."""
        for ext in (".pkt", ".json"):
            try:
                _unlink_retry(cdir / f"{name}{ext}")
            except OSError:
                pass

    @staticmethod
    def _protected(cdir: Path, name: str) -> str | None:
        """None: ordinary. "label", "saved by you": kept forever. "at start": newest 10 kept."""
        try:
            m = json.loads(_read_bytes(cdir / f"{name}.json").decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return None                                        # no readable manifest: not a usable save point
        if not isinstance(m, dict):
            return None
        if m.get("label"):
            return "label"
        return m.get("reason") if m.get("reason") in PROTECTED_REASONS else None

    def _write_atomic_bytes(self, path: Path, data: bytes) -> None:
        self._refuse_symlinks(path)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            _replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def _claimed(self) -> Path:
        self._claim_root()
        return self.root

    # -- canvas documents (0.3) ---------------------------------------------

    def save_topology(self, lab_id: str, topo: Topology) -> str:
        """Store a canvas (devices, cables) once per distinct content; returns its id.
        Devices are kept sorted by key and links sorted, as `Topology` promises.
        Wrong field types raise StoreError before anything is written."""
        try:
            data = _topo_to_json(topo)
            _topo_from_json(data)                       # the same checks a load makes
        except (*_BAD_FILE, RecursionError) as exc:
            raise StoreError(f"not a valid canvas ({type(exc).__name__})") from None
        tdir = self._private_dir(self._lab_write_dir(lab_id) / "topology")
        path = tdir / f"{data['id']}.json"
        if path.exists() or path.is_symlink():
            try:
                self.load_topology(lab_id, data["id"])
                if _POSIX:
                    os.chmod(path, 0o600, follow_symlinks=False)
                return data["id"]
            except UnknownFormatError:
                raise                                   # a newer version's file: never overwrite
            except CorruptSnapshotError:
                pass                                    # damaged: rewrite it
        self._write_atomic(path, json.dumps(data, sort_keys=True, indent=1))
        return data["id"]

    def load_topology(self, lab_id: str, topo_id: str) -> Topology:
        if not isinstance(topo_id, str) or not _HEX64.match(topo_id):
            raise StoreError("not a topology id")
        path = self.lab_dir(lab_id) / "topology" / f"{topo_id}.json"
        self._refuse_symlinks(path)
        if not path.is_file():
            raise StoreError("no such topology for this lab")
        try:
            data = json.loads(_read_bytes(path).decode("utf-8"))
            if isinstance(data, dict) and _unknown_format(data.get("format"), (1,)):
                raise UnknownFormatError("this canvas was saved by a newer ciscopktrewind; update to read it")
            topo = _topo_from_json(data)
            ok = data["id"] == topo_id and data["checksum"] == _checksum(data) \
                and _topo_to_json(topo)["id"] == topo_id
        except _BAD_FILE as exc:
            raise CorruptSnapshotError(f"unreadable topology file ({type(exc).__name__})") from None
        if not ok:
            raise CorruptSnapshotError("topology file doesn't match its id or checksum")
        return topo

    # -- the lab pointer (0.3) ------------------------------------------------
    #
    # current-lab.json at the root says which lab is open, so a command finds it without
    # guessing from device overlap. Keys on disk:
    #   lab_id        16 hex
    #   active_file   the .pkt Packet Tracer has open (None if unknown)
    #   pid           the watcher's process id (None: set by a command, nobody watching)
    #   host          socket.gethostname() of the writer
    #   set_at        when it was last set (UTC, ISO 8601)
    #   heartbeat_at  last heartbeat (UTC, ISO 8601)
    # current_lab() adds `watching`: True when the pid is alive (if it's on this host)
    # and the heartbeat is under HEARTBEAT_STALE seconds old.

    def set_current_lab(self, lab_id: str, active_file: str | None, watcher_pid: int | None) -> None:
        self.lab_dir(lab_id)                            # validates the id
        if active_file is not None and not isinstance(active_file, str):
            raise StoreError("active_file must be text")
        if watcher_pid is not None and (isinstance(watcher_pid, bool) or not isinstance(watcher_pid, int)):
            raise StoreError("watcher_pid must be a process id")
        with self._pointer_mutex():
            now = _iso(_now())
            self._write_pointer({"lab_id": lab_id, "active_file": active_file, "pid": watcher_pid,
                                 "host": _host(), "set_at": now, "heartbeat_at": now})

    def heartbeat(self, lab_id: str) -> bool:
        """Refresh the pointer's heartbeat. False (nothing written) when the pointer is
        missing, names another lab, or belongs to another live watcher."""
        self.lab_dir(lab_id)
        with self._pointer_mutex():                     # read-modify-write: no lost update
            cur = self._read_pointer()
            if cur is None or cur["lab_id"] != lab_id:
                return False
            me = os.getpid()
            if cur["pid"] not in (None, me) and cur["host"] == _host() and _pid_alive(cur["pid"]) is not False:
                return False
            cur.update(pid=me, host=_host(), heartbeat_at=_iso(_now()))
            cur.pop("watching", None)
            self._write_pointer(cur)
            return True

    @contextlib.contextmanager
    def _pointer_mutex(self):
        """A tiny O_EXCL lock around every pointer write (current-lab.json.lock). One left
        by a crash is removed after 5 s."""
        self._claimed()
        path = self.root / POINTER_LOCK
        token = os.urandom(8).hex().encode("ascii")
        deadline = time.monotonic() + 5.0
        while True:
            self._refuse_symlinks(path)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(token)
                break
            except FileExistsError:
                try:
                    seen = os.stat(path)
                except FileNotFoundError:
                    continue
                except PermissionError:
                    _delete_pending(deadline, 0.005)
                    continue
                age = _now() - seen.st_mtime
                if age > 5.0 or age < -CLOCK_SKEW:              # old, or stamped in the future: a crash
                    self._break_lock(path, seen, None, stale_after=5.0)
                elif time.monotonic() > deadline:
                    raise StoreError("the store is busy (another ciscopktrewind is updating it)") from None
                else:
                    time.sleep(0.005)
            except PermissionError:
                _delete_pending(deadline, 0.005)        # Windows: the last holder's lock is still being deleted
        try:
            yield
        finally:
            try:                                        # remove it only if it is still ours
                if _read_bytes(path) == token:
                    _unlink_retry(path)
            except OSError:
                pass

    def current_lab(self) -> dict | None:
        """The pointer (keys above, plus `watching`), or None if there's none or it's unreadable."""
        cur = self._read_pointer()
        if cur is None:
            return None
        alive = None
        if cur["pid"] is not None and cur["host"] == _host():
            alive = _pid_alive(cur["pid"])
        beat = _parse_iso(cur["heartbeat_at"])
        fresh = beat is not None and _now() - beat <= HEARTBEAT_STALE
        cur["watching"] = bool(cur["pid"] is not None and alive is not False and fresh)
        return cur

    def _write_pointer(self, data: dict) -> None:
        self._claimed()
        self._write_atomic(self.root / POINTER, json.dumps(data, sort_keys=True))

    def _read_pointer(self) -> dict | None:
        path = self.root / POINTER
        try:
            self._refuse_symlinks(path)
            d = json.loads(_read_bytes(path).decode("utf-8"))
        except (OSError, ValueError, StoreError):
            return None
        if not (isinstance(d, dict) and isinstance(d.get("lab_id"), str) and _LAB_ID.match(d["lab_id"])):
            return None
        pid = d.get("pid")
        out = {
            "lab_id": d["lab_id"],
            "active_file": d.get("active_file") if isinstance(d.get("active_file"), str) else None,
            "pid": pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
            "host": d.get("host") if isinstance(d.get("host"), str) else "",
            "set_at": d.get("set_at") if isinstance(d.get("set_at"), str) else None,
            "heartbeat_at": d.get("heartbeat_at") if isinstance(d.get("heartbeat_at"), str) else None,
        }
        return out

    # -- locks (0.3) ------------------------------------------------------------

    @contextlib.contextmanager
    def lock(self, lab_id: str, kind: str) -> Iterator[LockHandle]:
        """One watcher per lab ("watch") and one mutating operation at a time ("op").

        The lock is labs/<lab>/locks/<kind>.lock, created with O_EXCL. It holds pid,
        started, kind, host and a token; its modification time is the heartbeat,
        refreshed every LOCK_BEAT seconds by a background thread while held.
        A lock left behind is stale (and taken over) when:
          "watch": its pid is dead (same host); when that can't be told, no heartbeat
                   for HEARTBEAT_STALE seconds;
          "op":    no heartbeat for HEARTBEAT_STALE seconds, or its pid is dead.
        Otherwise BusyError(holder)."""
        if kind not in LOCK_KINDS:
            raise StoreError(f"unknown lock kind {kind!r}")
        ldir = self._private_dir(self._lab_write_dir(lab_id) / "locks")
        path = ldir / f"{kind}.lock"
        holder = {"pid": os.getpid(), "started": _iso(_now()), "kind": kind, "host": _host(),
                  "token": _secrets.token_hex(16)}
        _HELD_TOKENS.add(holder["token"])               # before the file exists: never judged ours-but-stale
        try:
            self._acquire(path, holder)
        except BaseException:
            _HELD_TOKENS.discard(holder["token"])
            raise
        handle = LockHandle(path=path, holder={k: v for k, v in holder.items() if k != "token"},
                            _token=holder["token"])
        stop = threading.Event()
        beat = threading.Thread(target=_lock_beat, args=(handle, stop), daemon=True,
                                name=f"ciscopktrewind-{kind}-lock")
        beat.start()
        try:
            yield handle
        finally:
            stop.set()
            beat.join(timeout=2)
            try:
                if _lock_token(path) == handle._token:
                    _unlink_retry(path)
            finally:
                _HELD_TOKENS.discard(handle._token)

    def lock_holder(self, lab_id: str, kind: str) -> dict | None:
        """Who holds a live lock of that kind (pid, started, kind, host), or None."""
        if kind not in LOCK_KINDS:
            raise StoreError(f"unknown lock kind {kind!r}")
        path = self.lab_dir(lab_id) / "locks" / f"{kind}.lock"
        self._refuse_symlinks(path)
        info = _read_lock(path)
        if info is None or _lock_stale(path, info):
            return None
        return {k: v for k, v in info.items() if k != "token"}

    def _acquire(self, path: Path, holder: dict) -> None:
        body = json.dumps(holder, sort_keys=True).encode("utf-8")
        deadline = time.monotonic() + 5.0               # for Windows "delete pending" retries only
        tries = 0
        while tries < 50:
            tries += 1
            self._refuse_symlinks(path)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
            except PermissionError:
                _delete_pending(deadline, 0.02)         # Windows: the last holder's lock is still being deleted
                tries -= 1                              # (bounded by the deadline instead)
                continue
            except FileExistsError:
                try:
                    seen = os.stat(path)
                except FileNotFoundError:
                    continue                            # gone in between: try again
                except PermissionError:
                    _delete_pending(deadline, 0.02)
                    tries -= 1
                    continue
                info = _read_lock(path)
                if info is None:
                    if _now() - seen.st_mtime < 2.0:
                        time.sleep(0.02)                # being written right now
                        continue
                    info = {}                           # empty or garbage for a while: a crash
                if info and not _lock_stale(path, info):
                    raise BusyError({k: v for k, v in info.items() if k != "token"})
                self._break_lock(path, seen, info)
                continue
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(body)
                    f.flush()
                    os.fsync(f.fileno())
            except BaseException:
                with contextlib.suppress(OSError):
                    path.unlink()
                raise
            return
        raise StoreError("couldn't take the lab's lock; try again")

    def _break_lock(self, path: Path, seen: os.stat_result, info: dict | None,
                    stale_after: float | None = None) -> None:
        """Remove a stale lock, but only the very file we judged stale: a breaker file
        (O_EXCL) lets one process at a time re-check it. Same inode, same mtime and same
        content, judged again inside the breaker; anything else is someone's new lock."""
        breaker = path.with_name(path.name + ".break")
        try:
            fd = os.open(breaker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
        except PermissionError:
            if _POSIX:
                raise
            time.sleep(0.02)                            # Windows: another breaker's file is being deleted
            return
        except FileExistsError:
            age = _age(breaker)
            if age is not None and age > 30:            # a breaker that crashed
                with contextlib.suppress(OSError):
                    breaker.unlink()
            time.sleep(0.02)
            return
        os.close(fd)
        try:
            try:
                st = os.stat(path)
            except FileNotFoundError:
                return
            except PermissionError:
                if _POSIX:
                    raise
                return                                  # Windows: being deleted by someone else
            if (st.st_ino, st.st_mtime_ns, st.st_size) != (seen.st_ino, seen.st_mtime_ns, seen.st_size):
                return                                  # replaced or refreshed since we looked
            if stale_after is not None:                 # the pointer mutex: judged by age alone
                age = _now() - st.st_mtime
                if age > stale_after or age < -CLOCK_SKEW:
                    _unlink_retry(path)
                return
            now = _read_lock(path)
            if info:
                still = now == info and _lock_stale(path, now)
            else:
                still = now is None and _now() - st.st_mtime >= 2.0
            if still:
                _unlink_retry(path)
        finally:
            _unlink_retry(breaker)

    # -- housekeeping (0.3) -------------------------------------------------------

    def forget(self, lab_id: str) -> dict:
        """Delete a lab: its timeline, console log, save points, canvases, locks and the
        pointer if it names this lab. Device histories seen only in this lab go too;
        those another lab also knows are kept. Refuses (BusyError) while the lab is
        being watched or changed. Returns {"lab": bool, "devices": n removed}."""
        ldir = self.lab_dir(lab_id)
        self._refuse_symlinks(ldir)
        removed = 0
        existed = ldir.is_dir()
        if existed:
            # Both locks for the whole deletion: no `start` or undo can slip in between.
            with self.lock(lab_id, "op"), self.lock(lab_id, "watch"):
                mine, _, _ = self._lab_device_refs(ldir)
                others: set[str] = set()
                other_ids: set[str] = set()
                certain = True
                for d in (ldir.parent.iterdir() if ldir.parent.is_dir() else ()):
                    if d.name != lab_id and _LAB_ID.match(d.name) and d.is_dir() and not d.is_symlink():
                        keys, ids, sure = self._lab_device_refs(d)
                        others |= keys
                        other_ids |= ids
                        certain = certain and sure
                for child in sorted(ldir.iterdir()):
                    if child.name != "locks":
                        self._remove(child)
                if certain:                             # an old timeline without keys: keep every device
                    for key in sorted(mine - others):
                        ddir = self.root / "devices" / key
                        self._refuse_symlinks(ddir)
                        if not ddir.is_dir() or any((ddir / "snapshots" / f"{i}.json").exists() for i in other_ids):
                            continue                    # another lab's save point still needs it
                        self._remove(ddir)
                        removed += 1
            # The locks are released; the directories go last. Not empty means someone
            # took a lock in the meantime: leave it to them.
            for d in (ldir / "locks", ldir):
                with contextlib.suppress(FileNotFoundError):
                    try:
                        d.rmdir()
                    except OSError:
                        break
        with self._pointer_mutex():
            cur = self._read_pointer()
            if cur is not None and cur["lab_id"] == lab_id:
                _unlink_retry(self.root / POINTER)
        return {"lab": existed, "devices": removed}

    def _remove(self, path: Path) -> None:
        """Delete a file or folder for real, or raise StoreError."""
        self._refuse_symlinks(path)
        if path.is_dir():
            _rmtree(path)
        else:
            _unlink_retry(path)
        if path.exists():
            raise StoreError(f"couldn't delete {path}; close any program using it and try again")

    def _lab_device_refs(self, ldir: Path) -> tuple[set[str], set[str], bool]:
        """(device keys, snapshot ids, certain) a lab refers to: lab.json, every `key`
        in its timeline, and its save points' manifests (devices, device_keys,
        facts_ids). `certain` is False when something couldn't be read, or the timeline
        has device entries without a key (0.1): then nothing can be called unshared."""
        keys: set[str] = set()
        ids: set[str] = set()
        certain = True
        if (ldir / "lab.json").is_file():
            try:
                keys |= {k for k in json.loads(_read_bytes(ldir / "lab.json").decode("utf-8"))["device_keys"]
                         if isinstance(k, str)}
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                certain = False
        if (ldir / "timeline.jsonl").is_file():
            entries, damaged = self._read_timeline(ldir.name)
            certain = certain and not damaged
            for e in entries:
                if isinstance(e.get("key"), str):
                    keys.add(e["key"])
                elif e.get("device") is not None:
                    certain = False
        cdir = ldir / "checkpoints"
        for m in sorted(cdir.glob("*.json")) if cdir.is_dir() else ():
            try:
                d = json.loads(_read_bytes(m).decode("utf-8"))
                ids |= {v for v in (d.get("devices") or {}).values() if isinstance(v, str)}
                keys |= {k for k in (d.get("device_keys") or ()) if isinstance(k, str)}
                facts = d.get("facts_ids") or {}
                keys |= {k for k in facts if isinstance(k, str)}
                ids |= {v for v in facts.values() if isinstance(v, str)}
            except (OSError, ValueError, AttributeError, TypeError, RecursionError):
                certain = False
        return {k for k in keys if _DEVICE_KEY.match(k)}, {i for i in ids if _HEX64.match(i)}, certain

    def has_space(self, min_bytes: int) -> bool:
        """At least `min_bytes` free where the store lives. True when it can't be told
        (a failed check must not stop watching)."""
        p = self.root
        while not p.exists() and p.parent != p:
            p = p.parent
        try:
            return shutil.disk_usage(p).free >= min_bytes
        except OSError:
            return True

    # -- filesystem ----------------------------------------------------------

    def _device_dir(self, identity: DeviceIdentity, create: bool = False) -> Path:
        path = self.root / "devices" / device_key(identity)
        if create:
            self._claim_root()
            self._private_dir(self.root / "devices")
            self._private_dir(path)
        else:
            self._refuse_symlinks(path)
        return path

    def _claim_root(self) -> None:
        """Use the root only if it's new, empty, or already ours."""
        if self.root.is_symlink():
            raise StoreError(f"refusing to use a symlinked store root: {self.root}")
        if self.root.is_dir() and not (self.root / MARKER).is_file():
            # Another thread may be creating the store right now: only our own
            # names (the marker, its temp file, devices/) count as "ours".
            ours = (MARKER, "devices", "labs", POINTER, POINTER_LOCK, PRIVACY)
            foreign = [p.name for p in self.root.iterdir()
                       if p.name not in ours and not any(p.name.startswith(f".{n}.") for n in ours)]
            if foreign:
                raise StoreError(f"{self.root} already holds other files; refusing to take it over")
        new = not (self.root / MARKER).is_file()
        self._private_dir(self.root)
        if new:
            self._write_atomic(self.root / MARKER, "ciscopktrewind snapshot store\n")
        if not _POSIX and (new or not (self.root / PRIVACY).is_file()):
            # Once per store (a 0.2 store gets it on its first 0.3 write), kept on disk so
            # later runs can say whether it worked instead of "unconfirmed" forever.
            self.private = _windows_make_private(self.root)
            self._write_atomic(self.root / PRIVACY, json.dumps(
                {"private": self.private, "checked_at": _iso(_now())}, sort_keys=True))

    def _read_privacy(self) -> bool | None:
        try:
            value = json.loads(_read_bytes(self.root / PRIVACY).decode("utf-8")).get("private")
        except (OSError, ValueError, AttributeError):
            return None
        return value if isinstance(value, bool) else None

    def _refuse_symlinks(self, path: Path) -> None:
        """No symlink anywhere from the root down to `path`."""
        p = path
        while True:
            if p.is_symlink() or _is_junction(p):
                raise StoreError(f"refusing to follow a symlink inside the store: {p}")
            if p == self.root or p.parent == p:
                return
            p = p.parent

    def _private_dir(self, path: Path) -> Path:
        self._refuse_symlinks(path)
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.is_dir():
            raise StoreError(f"not a directory: {path}")
        if _POSIX:
            os.chmod(path, 0o700)
        return path

    def _write_atomic(self, path: Path, text: str) -> None:
        self._refuse_symlinks(path)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)  # 0600, unique
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            _replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def _append(self, path: Path, text: str) -> None:
        self._refuse_symlinks(path)
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | _NOFOLLOW | _BINARY, 0o600)
        except OSError as exc:
            raise StoreError(f"can't open {path.name}: {exc.strerror}") from None
        with _APPEND_LOCK, os.fdopen(fd, "r+b") as f, _file_lock(f):
            size = f.seek(0, os.SEEK_END)
            if size:
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":                  # torn by a crash: drop the partial line
                    f.seek(0)
                    data = f.read()
                    f.truncate(data.rfind(b"\n") + 1)
            f.write(text.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        if _POSIX:
            os.chmod(path, 0o600)


_APPEND_LOCK = threading.Lock()


@contextlib.contextmanager
def _file_lock(f):
    """Exclusive lock on an open file, across processes (`start` and `undo` both append
    to the timeline). Without it the torn-line repair could cut another writer's line."""
    if _POSIX:
        import fcntl
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        return
    import msvcrt
    pos = f.tell()
    f.seek(0)
    for _ in range(200):                       # LK_NBLCK fails at once if held: retry ~10 s
        try:
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            break
        except OSError:
            time.sleep(0.05)
    else:
        raise StoreError("the store is busy (another ciscopktrewind is writing)")
    f.seek(pos)
    try:
        yield
    finally:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


@dataclass
class LockHandle:
    """What `lock` yields. `beat()` refreshes the heartbeat by hand (a thread also does);
    `lost` turns True if the lock file was taken over (we were judged stale)."""

    path: Path
    holder: dict
    _token: str = field(repr=False, default="")
    lost: bool = False

    def beat(self) -> bool:
        if _lock_token(self.path) != self._token:
            self.lost = True
            return False
        with contextlib.suppress(OSError):
            os.utime(self.path)
        return True


def _lock_beat(handle: LockHandle, stop: threading.Event) -> None:
    while not stop.wait(LOCK_BEAT):
        if not handle.beat():
            return


def _read_lock(path: Path) -> dict | None:
    try:
        d = json.loads(_read_bytes(path).decode("utf-8"))
    except (OSError, ValueError):
        return None
    if not (isinstance(d, dict) and isinstance(d.get("pid"), int) and d.get("kind") in LOCK_KINDS):
        return None
    return d


def _lock_token(path: Path) -> str | None:
    info = _read_lock(path)
    return info.get("token") if info else None


def _age(path: Path) -> float | None:
    try:
        return _now() - path.stat().st_mtime
    except OSError:
        return None


def _lock_stale(path: Path, info: dict) -> bool:
    age = _age(path)
    if age is None:
        return True
    local = info.get("host") == _host()
    if local and info["pid"] == os.getpid() and info.get("token") not in _HELD_TOKENS:
        return True                             # our pid, not our lock: a dead process's pid, reused by us
    alive = _pid_alive(info["pid"]) if local else None
    reused = None
    if alive is True and not _POSIX:            # Windows reuses pids quickly: is it still the holder?
        reused = _windows_pid_reused(info["pid"], info.get("started"))
        if reused:
            return True
    if info["kind"] == "watch":
        if alive is True and not _POSIX and reused is None:   # Windows, can't tell ("access denied" reads as alive):
            return age > WATCH_REUSED_PID_STALE # a long-silent heartbeat outweighs a live pid
        return alive is False or (alive is None and age > HEARTBEAT_STALE)
    if alive is True:
        return age > OP_LOCAL_STALE             # a live local holder: a clock jump mustn't steal it
    return alive is False or age > HEARTBEAT_STALE


def _pid_alive(pid: int) -> bool | None:
    """True / False, or None when it can't be told (then heartbeats decide)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if _POSIX:
        try:
            os.kill(pid, 0)                     # signal 0: existence check only
        except ProcessLookupError:
            return False
        except PermissionError:
            return True                         # exists, owned by someone else
        except OSError:
            return None
        return True
    return _windows_pid_alive(pid)              # never os.kill on Windows: it terminates


def _windows_pid_alive(pid: int) -> bool | None:
    try:
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)   # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(0x1000, False, pid)           # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            err = ctypes.get_last_error()
            return False if err == 87 else (True if err == 5 else None)   # invalid parameter / access denied
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return None
            return code.value == 259                                # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    except Exception:                           # noqa: BLE001 - no ctypes/kernel32: heartbeat only
        return None


def _windows_pid_reused(pid: int, started) -> bool | None:
    """Windows: True when the live process `pid` was created after the lock's `started`
    time (so it is not the holder: the pid was reused), False when it is the holder,
    None when that can't be told."""
    since = _parse_iso(started)
    born = _windows_process_born(pid)
    if since is None or born is None:
        return None
    return born > since + 2.0                   # `started` is cut to the second; allow a little slack


def _windows_process_born(pid: int) -> float | None:
    """Creation time of process `pid` (Unix seconds) from GetProcessTimes, or None."""
    try:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)   # type: ignore[attr-defined]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.OpenProcess(0x1000, False, pid)           # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            times = [wintypes.FILETIME() for _ in range(4)]         # creation, exit, kernel, user
            if not kernel32.GetProcessTimes(wintypes.HANDLE(handle), *(ctypes.byref(t) for t in times)):
                return None
            ticks = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime   # 100 ns since 1601
            return ticks / 1e7 - 11644473600.0 if ticks else None
        finally:
            kernel32.CloseHandle(handle)
    except Exception:                           # noqa: BLE001 - no ctypes/kernel32: can't tell
        return None


def _delete_pending(deadline: float, pause: float) -> None:
    """After a PermissionError from creating (O_EXCL) or stat-ing a lock file. On Windows
    that is a file whose deletion is still pending (another process removed it while
    something still had it open): wait and try again, up to `deadline`. Elsewhere, or
    once the deadline passes, it is a real permission problem: re-raise it."""
    if _POSIX or time.monotonic() > deadline:
        raise                                   # noqa: PLE0704 - called from an except block
    time.sleep(pause)


def _host() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return ""


def _now() -> float:
    return time.time()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(text) -> float | None:
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def _read_bytes(path: Path) -> bytes:
    """Path.read_bytes, retried briefly on Windows, where a reader gets PermissionError
    while a writer holds the file's mandatory lock (msvcrt) or is replacing it."""
    for attempt in range(80):
        try:
            return path.read_bytes()
        except PermissionError:
            if _POSIX or attempt == 79:
                raise
            time.sleep(0.025)
    raise AssertionError("unreachable")


def _unlink_retry(path: Path) -> None:
    """Remove a file if it's there, retried briefly on Windows (like _replace)."""
    for attempt in range(40):
        try:
            path.unlink()
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if _POSIX or attempt == 39:
                raise
            time.sleep(0.025)


def _rmtree(path: Path) -> None:
    """Best effort per file (Windows read-only files are made writable); the caller checks
    that the folder is really gone."""
    def retry(func, p, _exc):
        with contextlib.suppress(OSError):
            os.chmod(p, 0o700)                  # Windows: read-only files can't be deleted
            func(p)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


def _unknown_format(fmt, known=_FORMATS) -> bool:
    """A format number this version doesn't know (a newer file). Not a number at all is
    plain damage, which may be repaired."""
    return isinstance(fmt, int) and not isinstance(fmt, bool) and fmt not in known


def _check_facts(facts) -> None:
    """Facts must be ((key, scalar), ...) sorted by key, keys unique (model.Facts)."""
    if not isinstance(facts, tuple):
        raise StoreError("facts must be a tuple")
    prev = None
    for item in facts:
        if not (isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str)
                and isinstance(item[1], (str, int, bool))):
            raise StoreError("each fact must be (key, text | number | true/false)")
        if prev is not None and item[0] <= prev:
            raise StoreError("facts must be sorted by key, keys unique")
        prev = item[0]


def _secret_fact(key: str) -> bool:
    """Secret per facts.SCHEMA; a key this version doesn't know counts as secret."""
    from .facts import spec_for
    spec = spec_for(key)
    return spec is None or spec.secret


def _check_label(label) -> str | None:
    if label is None:
        return None
    if not isinstance(label, str) or not label.strip():
        raise StoreError("a save point name can't be empty")
    label = label.strip()
    if len(label) > 64 or any(ord(c) < 32 or ord(c) == 127 for c in label):
        raise StoreError("a save point name is at most 64 characters, without control characters")
    return label


def _topo_to_json(t: Topology) -> dict:
    devices = sorted(
        ({"key": d.key, "name": d.name, "model": d.model, "serial": d.serial, "type": d.type,
          "x": float(d.x), "y": float(d.y), "power": d.power, "weak_key": d.weak_key} for d in t.devices),
        key=lambda d: (d["key"], d["name"]))
    links = sorted(
        ({"a_key": lk.a_key, "a_port": lk.a_port, "b_key": lk.b_key, "b_port": lk.b_port, "cable": lk.cable}
         for lk in t.links),
        key=lambda lk: (lk["a_key"], lk["a_port"], lk["b_key"], lk["b_port"], lk["cable"]))
    core = {"devices": devices, "links": links}
    # notes and the description are part of the canvas; left out when absent, so a canvas
    # without them keeps the id it always had (0.3 stores stay readable and matching)
    if t.notes:
        core["notes"] = sorted(({"id": n.id, "text": n.text, "x": float(n.x), "y": float(n.y)} for n in t.notes),
                               key=lambda n: n["id"])
    if t.description is not None:
        core["description"] = t.description
    body = json.dumps(core, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    data = {"format": 1, "id": hashlib.sha256(("ciscopktrewind topology format 1\n" + body).encode()).hexdigest(),
            **core}
    data["checksum"] = _checksum(data)
    return data


def _topo_from_json(d: dict) -> Topology:
    if not isinstance(d, dict) or d.get("format") != 1:
        raise ValueError("unknown topology format")
    for key in ("id", "checksum"):
        if not isinstance(d[key], str):
            raise TypeError(f"{key} must be text")
    devices = []
    for x in d["devices"]:
        if not (all(isinstance(x[k], str) for k in ("key", "name", "model", "serial"))
                and isinstance(x["type"], int) and not isinstance(x["type"], bool)
                and all(isinstance(x[k], (int, float)) and not isinstance(x[k], bool) for k in ("x", "y"))
                and isinstance(x["power"], bool) and isinstance(x["weak_key"], bool)):
            raise TypeError("bad device")
        devices.append(TopoDevice(x["key"], x["name"], x["model"], x["serial"], x["type"],
                                  float(x["x"]), float(x["y"]), x["power"], x["weak_key"]))
    links = []
    for x in d["links"]:
        if not all(isinstance(x[k], str) for k in ("a_key", "a_port", "b_key", "b_port", "cable")):
            raise TypeError("bad link")
        links.append(TopoLink(x["a_key"], x["a_port"], x["b_key"], x["b_port"], x["cable"]))
    notes = []
    for x in d.get("notes", []):
        if not (isinstance(x["id"], str) and isinstance(x["text"], str)
                and all(isinstance(x[k], (int, float)) and not isinstance(x[k], bool) for k in ("x", "y"))):
            raise TypeError("bad note")
        notes.append(TopoNote(x["id"], x["text"], float(x["x"]), float(x["y"])))
    description = d.get("description")
    if description is not None and not isinstance(description, str):
        raise TypeError("description must be text")
    return Topology(devices=tuple(devices), links=tuple(links), notes=tuple(notes), description=description)


def _identity_json(i: DeviceIdentity) -> dict:
    return {"model": i.model, "serial": i.serial, "hostname": i.hostname}


def _checksum(data: dict) -> str:
    body = {k: v for k, v in data.items() if k != "checksum"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def _to_json(s: Snapshot) -> dict:
    """Format 1 (exactly the 0.1/0.2 file) without facts; format 2 adds `facts`.
    The checksum covers every field, facts included."""
    data = {
        "format": 2 if s.facts else 1,
        "id": s.id,
        "config_text": s.config_text,
        "vlans": [[v.number, v.name] for v in s.vlans],
        "identity": _identity_json(s.identity),
        "source": s.source,
        "origin": s.origin,
        "taken_at": s.taken_at,
    }
    if s.facts:
        data["facts"] = json.loads(facts_json(s.facts))
    data["checksum"] = _checksum(data)
    return data


def _from_json(d: dict) -> Snapshot:
    """Format 1 or 2. Anything else raises (load reports it as CorruptSnapshotError)."""
    if not isinstance(d, dict) or d.get("format") not in _FORMATS or isinstance(d.get("format"), bool):
        raise ValueError("unknown snapshot format")
    facts: Facts = ()
    if d["format"] == 2:
        items = []
        for item in d["facts"]:
            k, v = item
            if not (isinstance(k, str) and isinstance(v, (str, int, bool)) and not isinstance(v, float)):
                raise TypeError("bad fact")
            items.append((k, v))
        facts = tuple(items)
        if not facts:
            raise ValueError("a format-2 snapshot has facts")
        try:
            _check_facts(facts)
        except StoreError:
            raise ValueError("facts out of order") from None
    elif "facts" in d:
        raise ValueError("a format-1 snapshot has no facts")
    for key in ("id", "config_text", "source", "origin", "taken_at", "checksum"):
        if not isinstance(d[key], str):
            raise TypeError(f"{key} must be text")
    if d["origin"] not in ("captured", "imported"):
        raise ValueError("bad origin")
    ident = d["identity"]
    if not (isinstance(ident, dict) and all(isinstance(ident.get(k), str) for k in ("model", "serial", "hostname"))):
        raise TypeError("bad identity")
    vlans = []
    for item in d["vlans"]:
        n, name = item
        if not (isinstance(n, int) and isinstance(name, str)):
            raise TypeError("bad VLAN entry")
        vlans.append(VlanEntry(n, name))
    return Snapshot(
        id=d["id"],
        config_text=d["config_text"],
        vlans=tuple(vlans),
        identity=DeviceIdentity(ident["model"], ident["serial"], ident["hostname"]),
        source=d["source"],
        origin=d["origin"],
        taken_at=d["taken_at"],
        facts=facts,
    )



def _replace(src: str, dst: Path) -> None:
    """os.replace, retried briefly: on Windows it fails with "Access is denied" while
    another thread or a reader has the destination open (CI, 2026-12-01)."""
    import time
    for attempt in range(40):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if _POSIX or attempt == 39:
                raise
            time.sleep(0.025)


def _is_junction(p: Path) -> bool:
    """Windows directory junctions act like symlinks (Path.is_junction is Python 3.12+)."""
    check = getattr(p, "is_junction", None)
    try:
        return bool(check()) if check else False
    except OSError:
        return False


def _windows_make_private(root: Path) -> bool:
    """Owner-only access on Windows: drop inherited permissions, grant only this user.
    Returns False (reported by `status`) if icacls isn't available or fails."""
    import subprocess
    user = os.environ.get("USERNAME")
    if not user:
        return False
    try:
        r = subprocess.run(["icacls", str(root), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return r.returncode == 0
