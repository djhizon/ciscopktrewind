"""Snapshot store: private, content-addressed, append-only history.

Layout under the root (default: ~/.local/state/ciscopktrewind, never the working dir):

    .ciscopktrewind-store                           marker: this directory is ours
    devices/<device-key>/device.json            identity, latest hostname
    devices/<device-key>/snapshots/<id>.json    one file per distinct state
    devices/<device-key>/history.jsonl          every time a state was seen, in order

<device-key> is derived from model + serial (a renamed router is the same device);
<id> is `normalize.state_digest`. Both are hex, and ids coming from outside are
validated before they touch a path, so nothing a user types can escape the root.

Directories are 0700 and files 0600: snapshots hold password hashes, stored raw
because a restore must type them back. Symlinks are refused everywhere in the
store. Each snapshot file carries a checksum over all of its fields, and every
load re-checks it and the id. That catches corruption and careless edits; it does
NOT stop someone who can write to your home directory, who could rewrite a file
and its checksum together.

On Windows, file modes are not enforced: the store relies on the user profile's
own permissions there.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from .model import DeviceIdentity, Snapshot, VlanEntry
from .normalize import state_digest
from .parse import ConfigParseError
from .redact import redact as _redact

APP = "ciscopktrewind"
MARKER = ".ciscopktrewind-store"
MIN_PREFIX = 6
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PREFIX = re.compile(r"^[0-9a-f]{%d,64}$" % MIN_PREFIX)
_LAB_ID = re.compile(r"^[0-9a-f]{16}$")
_CHECKPOINT = re.compile(r"^\d{8}T\d{6}Z(-\d+)?$")
_POSIX = sys.platform != "win32"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BAD_FILE = (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError, ConfigParseError)


class StoreError(Exception):
    """A store operation can't be done (bad id, missing snapshot, unsafe path...)."""


class CorruptSnapshotError(StoreError):
    """A stored file doesn't match its own id, checksum or device."""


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
) -> Snapshot:
    vl = tuple(sorted(vlans, key=lambda v: (v.number, v.name)))
    return Snapshot(
        id=state_digest(config_text, vl),
        config_text=config_text,
        vlans=vl,
        identity=identity,
        source=source,
        origin=origin,
        taken_at=taken_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def device_key(identity: DeviceIdentity) -> str:
    return hashlib.sha256(f"{identity.model}\0{identity.serial}".encode()).hexdigest()[:32]


class SnapshotStore:
    def __init__(self, root: str | os.PathLike | None = None):
        self.root = Path(root) if root is not None else default_root()
        self.private: bool | None = True if _POSIX else None   # Windows: None = not verified

    # -- writing -------------------------------------------------------------

    def save(self, snapshot: Snapshot) -> bool:
        """Store a snapshot and record it in the device's history.
        Returns True if the state's file was (re)written."""
        if snapshot.id != state_digest(snapshot.config_text, snapshot.vlans):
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
            data = json.loads(path.read_bytes().decode("utf-8"))
            snap = _from_json(data)
            ok = (snap.id == snapshot_id
                  and data["checksum"] == _checksum(data)
                  and state_digest(snap.config_text, snap.vlans) == snapshot_id)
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
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            raise CorruptSnapshotError("history file is not text") from None
        lines = text.split("\n")
        # The last element is "" after a final newline, or a line torn by a crash
        # mid-write; either way it isn't a complete entry.
        out = []
        for n, line in enumerate(lines[:-1], 1):
            if not line.strip():
                continue
            try:
                d = json.loads(line)
                if not (isinstance(d, dict) and isinstance(d.get("snapshot_id"), str)
                        and _HEX64.match(d["snapshot_id"])
                        and all(isinstance(d.get(k), str) for k in ("taken_at", "source", "origin"))):
                    raise ValueError("bad entry")
                out.append(HistoryEntry(d["snapshot_id"], d["taken_at"], d["source"], d["origin"]))
            except _BAD_FILE:
                raise CorruptSnapshotError(f"history line {n} unreadable") from None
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
        """Config text to share or read; secrets hidden unless `redact=False`."""
        snap = self.load(identity, snapshot_id)
        text = snap.config_text if snap.config_text.endswith("\n") else snap.config_text + "\n"
        if snap.vlans:
            text += "! ciscopktrewind: VLAN table (not part of running-config on this device)\n"
            text += "".join(f"!   vlan {v.number} {v.name}\n" for v in snap.vlans)
        return _redact(text) if redact else text

    # -- labs and their timeline --------------------------------------------

    def lab_for(self, device_keys: list[str], names: list[str]) -> str:
        """The id of the stored lab these devices belong to, creating it if new.

        A lab is the same lab when at least half of its known devices are present,
        so adding or deleting a device doesn't start a new history.
        """
        keys = sorted(set(device_keys))
        labs = self._private_dir(self._claimed() / "labs")
        best, best_overlap = None, 0.0
        for d in sorted(labs.iterdir()) if labs.is_dir() else []:
            if not (_LAB_ID.match(d.name) and (d / "lab.json").is_file()):
                continue
            try:
                known = set(json.loads((d / "lab.json").read_text(encoding="utf-8"))["device_keys"])
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                continue
            overlap = len(known & set(keys)) / max(len(known), 1)
            if overlap >= 0.5 and overlap > best_overlap:
                best, best_overlap = d.name, overlap
        lab_id = best or hashlib.sha256("\0".join(keys).encode()).hexdigest()[:16]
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
        """Entries in order; a torn last line (crash mid-write) is ignored."""
        path = self.lab_dir(lab_id) / "timeline.jsonl"
        self._refuse_symlinks(path)
        if not path.is_file():
            return []
        try:
            lines = path.read_bytes().decode("utf-8").split("\n")
        except UnicodeDecodeError:
            raise CorruptSnapshotError("timeline is not text") from None
        out = []
        for n, line in enumerate(lines[:-1], 1):
            if line.strip():
                try:
                    entry = json.loads(line)
                    if not isinstance(entry, dict):
                        raise ValueError
                    out.append(entry)
                except ValueError:
                    raise CorruptSnapshotError(f"timeline line {n} unreadable") from None
        return out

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
            lines = path.read_bytes().split(b"\n")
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
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def save_console_cursor(self, lab_id: str, cursor: dict) -> None:
        cdir = self._private_dir(self._lab_write_dir(lab_id) / "console")
        self._write_atomic(cdir / "cursor.json", json.dumps(cursor, sort_keys=True))

    # -- whole-lab save points (for rewind) ----------------------------------

    def save_checkpoint(self, lab_id: str, data: bytes, *, reason: str, at: str,
                        devices: dict[str, str], keep: int = 20) -> dict:
        """Store a .pkt the lab saved of itself, with a manifest; prune old ones."""
        if not data:
            raise StoreError("empty save point")
        cdir = self._private_dir(self._lab_write_dir(lab_id) / "checkpoints")
        name = at.replace("-", "").replace(":", "")            # 20261201T101409Z
        if (cdir / f"{name}.pkt").exists():
            name += f"-{len(list(cdir.glob(name + '*.pkt')))}"
        manifest = {"name": name, "at": at, "reason": reason, "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data), "devices": dict(sorted(devices.items()))}
        self._write_atomic_bytes(cdir / f"{name}.pkt", data)
        self._write_atomic(cdir / f"{name}.json", json.dumps(manifest, sort_keys=True))
        self._prune_checkpoints(cdir, keep)
        return manifest

    def checkpoints(self, lab_id: str) -> list[dict]:
        """Save points, oldest first; unreadable manifests are skipped."""
        cdir = self.lab_dir(lab_id) / "checkpoints"
        self._refuse_symlinks(cdir)
        out = []
        for m in sorted(cdir.glob("*.json")) if cdir.is_dir() else []:
            try:
                d = json.loads(m.read_text(encoding="utf-8"))
                if _CHECKPOINT.match(d["name"]) and (cdir / f"{d['name']}.pkt").is_file():
                    out.append(d)
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                continue
        return sorted(out, key=lambda d: d["at"])

    def checkpoint_bytes(self, lab_id: str, name: str) -> bytes:
        """The save point's file, only if it still matches its manifest's fingerprint."""
        if not _CHECKPOINT.match(name):
            raise StoreError("not a save point name")
        cdir = self.lab_dir(lab_id) / "checkpoints"
        self._refuse_symlinks(cdir / f"{name}.pkt")
        try:
            manifest = json.loads((cdir / f"{name}.json").read_text(encoding="utf-8"))
            data = (cdir / f"{name}.pkt").read_bytes()
        except (OSError, ValueError, UnicodeDecodeError):
            raise StoreError("save point is missing or unreadable") from None
        if hashlib.sha256(data).hexdigest() != manifest.get("sha256"):
            raise CorruptSnapshotError("save point file doesn't match its fingerprint")
        return data

    def _prune_checkpoints(self, cdir: Path, keep: int) -> None:
        """Keep the newest `keep`, plus the newest one of every older hour."""
        names = sorted(p.stem for p in cdir.glob("*.pkt") if _CHECKPOINT.match(p.stem))
        older = names[:-keep]                                  # the newest `keep` always stay
        newest_of_hour = {}
        for n in names:
            newest_of_hour[n[:11]] = n                         # 20261201T10 -> newest in that hour
        for n in older:
            if newest_of_hour[n[:11]] != n:
                for ext in (".pkt", ".json"):
                    (cdir / f"{n}{ext}").unlink(missing_ok=True)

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
            foreign = [p.name for p in self.root.iterdir()
                       if p.name not in (MARKER, "devices", "labs") and not p.name.startswith(f".{MARKER}.")]
            if foreign:
                raise StoreError(f"{self.root} already holds other files; refusing to take it over")
        new = not (self.root / MARKER).is_file()
        self._private_dir(self.root)
        if new:
            self._write_atomic(self.root / MARKER, "ciscopktrewind snapshot store\n")
            if not _POSIX:
                self.private = _windows_make_private(self.root)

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
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | _NOFOLLOW, 0o600)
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


def _identity_json(i: DeviceIdentity) -> dict:
    return {"model": i.model, "serial": i.serial, "hostname": i.hostname}


def _checksum(data: dict) -> str:
    body = {k: v for k, v in data.items() if k != "checksum"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def _to_json(s: Snapshot) -> dict:
    data = {
        "format": 1,
        "id": s.id,
        "config_text": s.config_text,
        "vlans": [[v.number, v.name] for v in s.vlans],
        "identity": _identity_json(s.identity),
        "source": s.source,
        "origin": s.origin,
        "taken_at": s.taken_at,
    }
    data["checksum"] = _checksum(data)
    return data


def _from_json(d: dict) -> Snapshot:
    if not isinstance(d, dict) or d.get("format") != 1:
        raise ValueError("unknown snapshot format")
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
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0
