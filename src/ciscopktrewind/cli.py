"""`ciscopktrewind` command line (paste mode).

Save a `show running-config` you copied from any IOS device, then later get the
exact commands that take the device back to it:

    ciscopktrewind snapshot working.txt --device R1
    ciscopktrewind history --device R1
    ciscopktrewind diff now.txt --to 3f9a1c --device R1
    ciscopktrewind plan now.txt --to 3f9a1c --device R1      # paste the output into the CLI

Live Packet Tracer (needs the [pt] extra and PT's MCP Control Center open; see README):

    ciscopktrewind pt watch R1 SW1           # snapshot automatically whenever a config changes
    ciscopktrewind pt history R1
    ciscopktrewind pt restore R1 --to 3f9a1c # shows the plan, asks, types it, verifies

FILE may be "-" for standard input. Output never shows secrets unless you pass
--show-secrets.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

from .model import DeviceIdentity
from .parse import ConfigParseError
from .plan import UnsafePlanError, plan
from .redact import redact
from .apply import RestoreRefused, restore
from .normalize import state_digest
from .store import SnapshotStore, StoreError, device_key, new_snapshot
from .transports import TransportError, paste

_HOSTNAME = re.compile(r"^hostname (\S+)", re.MULTILINE)


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8") as f:
        return f.read()


def _identity(name: str, config: str = "") -> DeviceIdentity:
    """Paste mode has no serial number: the --device name stands in for it."""
    m = _HOSTNAME.search(config)
    return DeviceIdentity(model="manual", serial=name, hostname=m.group(1) if m else name)


def _cmd_snapshot(a, store: SnapshotStore) -> int:
    text = _read(a.file)
    snap = store.import_text(text, (), _identity(a.device, text), source=f"file:{a.file}")
    fresh = len([h for h in store.history(snap.identity) if h.snapshot_id == snap.id]) == 1
    print(f"saved {snap.id[:12]} for {a.device}{'' if fresh else ' (same state as before)'}")
    return 0


def _cmd_history(a, store: SnapshotStore) -> int:
    if a.device is None:
        return _cmd_lab_history(a, store)
    hist = store.history(_identity(a.device))
    if not hist:
        print(f"no snapshots for {a.device}")
        return 0
    print(f"{'ID':<14}{'TAKEN (UTC)':<22}{'ORIGIN':<10}SOURCE")
    for h in hist:
        print(f"{h.snapshot_id[:12]:<14}{h.taken_at:<22}{h.origin:<10}{h.source}")
    return 0


def _cmd_show(a, store: SnapshotStore) -> int:
    ident = _identity(a.device)
    sys.stdout.write(store.export(ident, store.resolve(ident, a.id), redact=not a.show_secrets))
    return 0


def _target(a, store: SnapshotStore):
    ident = _identity(a.device)
    return store.load(ident, store.resolve(ident, a.to))


def _cmd_diff(a, store: SnapshotStore) -> int:
    p = plan(_read(a.current), _target(a, store).config_text)
    if not p.steps:
        print("no differences: the device already matches this snapshot")
        return 0
    verbs = {1: "remove", 2: "remove", 3: "add", 4: "add"}
    for s in p.steps:
        where = " > ".join(s.parent)
        line = redact(s.line).replace("\n", " / ")
        print(f"{verbs[s.phase]:<7}{(where + ': ') if where else ''}{line}"
              f"{f'  ({len(s.children)} line block)' if s.children else ''}   [{s.reason}]")
    return 0


def _cmd_plan(a, store: SnapshotStore) -> int:
    p = plan(_read(a.current), _target(a, store).config_text)
    if not p.steps:
        print("! nothing to do: the device already matches this snapshot")
        return 0
    text, held = paste.render(p, show_secrets=a.show_secrets)
    sys.stdout.write(text)
    if held:
        print(f"ciscopktrewind: {held} line(s) with secrets left out; add --show-secrets to include them",
              file=sys.stderr)
    return 0


# --- getting started: setup and status ------------------------------------------


def _lab_device_names() -> list[str]:
    """Connect to Packet Tracer and list the open lab's devices (for setup/status)."""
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
    return json.loads(raw)


def _ask(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def _cmd_setup(a, store: SnapshotStore) -> int:
    from . import pt_setup
    return pt_setup.setup(ask=_ask, connect=_lab_device_names, assume_yes=a.yes, repair=a.repair,
                          check=lambda installs: pt_setup.findings(installs))


def _cmd_status(a, store: SnapshotStore) -> int:
    from . import pt_setup
    from . import compat, __version__
    found = pt_setup.findings()
    print(f"ciscopktrewind {__version__}. Versions on this computer:")
    for line in compat.report(found):
        print(line)
    try:
        names = _lab_device_names()
        print(f"Connected: yes. Lab devices: {', '.join(names) if names else 'none'}.")
    except TransportError as exc:
        print(f"Connected: no ({exc}).")
    privacy = {True: "privately", False: "in", None: "in"}[store.private]
    note = "" if store.private else "  (couldn't confirm it's private to your account on this system)"
    print(f"Snapshots are kept {privacy} {store.root}{note}")
    return 0


# --- the whole lab: start, history, undo ----------------------------------------


def _connect_lab():
    """(PTLab, close). Replaced in tests; imports packet-tracer-mcp lazily."""
    from .transports import pt_bridge
    from .transports.pt import PTLab
    sender = pt_bridge.connect()
    return PTLab(sender), sender.close


def _lab_id(store: SnapshotStore, state) -> str:
    keys = [device_key(st.identity) for _, st in state.devices]
    keys += [device_key(DeviceIdentity(model, serial, name)) for name, model, serial in state.others]
    names = [n for n, _ in state.devices] + [o[0] for o in state.others]
    return store.lab_for(keys, names)


def _cmd_start(a, store: SnapshotStore) -> int:
    import time
    from .lab import Watcher
    lab, close = _connect_lab()
    try:
        log = not a.no_log
        state = lab.read_lab(console=log, startup=True)
        lab_id = _lab_id(store, state)
        watcher = Watcher(store, lab_id, log=log)
        for line in watcher.poll(state):
            print(line, flush=True)
        _take_save_point(lab, store, lab_id, state, "at start")
        print("Save point taken. Leave this window open. Undo a change any time with: ciscopktrewind undo"
              + ("\nEverything typed in the CLI tabs is logged (passwords hidden): ciscopktrewind log" if log
                 else ""), flush=True)
        polls, failing = 1, False
        last_change, last_point, pending = 0.0, time.monotonic(), False
        while a.max_polls == 0 or polls < a.max_polls:
            time.sleep(a.interval)
            polls += 1
            try:
                state = lab.read_lab(console=log, startup=watcher.startup_wanted())
            except TransportError as exc:
                if not failing:
                    print(f"Can't read the lab right now ({exc}); trying again.", flush=True)
                failing = True
                continue
            if failing:
                print("Reading the lab again.", flush=True)
            failing = False
            lines = watcher.poll(state)
            for line in lines:
                print(line, flush=True)
            now = time.monotonic()
            if lines:
                last_change, pending = now, True
            # A save point once things settle: 30 s after the last change, at most every 5 min.
            if pending and now - last_change >= a.save_quiet and now - last_point >= a.save_every:
                _take_save_point(lab, store, lab_id, state, "after changes")
                last_point, pending = now, False
    except KeyboardInterrupt:
        print("\nStopped. Your history is kept: ciscopktrewind history")
    finally:
        close()
    return 0


def _cmd_lab_history(a, store: SnapshotStore) -> int:
    from .lab import local_time, rewound, undoable
    lab, close = _connect_lab()
    try:
        lab_id = _lab_id(store, lab.read_lab())
    finally:
        close()
    t = store.timeline(lab_id)
    open_ = set(undoable(t))
    undone = {e.get("undoes") for e in t if e.get("kind") == "undo"}
    gone = rewound(t)
    rows = []
    for n, e in enumerate(t, 1):
        if a.filter and e.get("device") not in (a.filter, "lab"):
            continue
        kind = e.get("kind")
        if kind == "baseline":
            continue
        if kind == "savepoint":
            t5 = local_time(e.get("at", ""))[:5]
            rows.append(f"{'*':>4}  {local_time(e.get('at', ''))}  {e.get('summary')}   [rewind {t5}]")
            continue
        if kind == "rewind":
            text, hint = e.get("summary", "rewound"), ""
        elif kind == "undo":
            text, hint = f"{e.get('device')}: undid change {e.get('undoes')} ({e.get('result', 'done')})", ""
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
            hint = (f"undo {n}" if n in open_ else "undone" if n in undone else "rewound" if n in gone else
                    "by ciscopktrewind" if e.get("ours") else
                    "rewind" if kind in ("added", "removed", "cable") else "")
        rows.append(f"{n:>4}  {local_time(e.get('at', ''))}  {text}" + (f"   [{hint}]" if hint else ""))
    if not rows:
        print("No changes yet. Start watching with: ciscopktrewind start")
        return 0
    for row in reversed(rows[-a.n:]):
        print(row)
    return 0


def _cmd_log(a, store: SnapshotStore) -> int:
    """What was typed in the CLI tabs, oldest first (already redacted when it was stored)."""
    from .lab import local_time
    lab, close = _connect_lab()
    try:
        lab_id = _lab_id(store, lab.read_lab())
    finally:
        close()
    entries, damaged = store.console_log(lab_id)
    if a.device:
        entries = [e for e in entries if e.get("device") == a.device]
    if not a.all:
        entries = [e for e in entries if not e.get("earlier")]
    rows: list[str] = []
    for e in entries:
        when = "before  " if e.get("earlier") else local_time(e.get("at", ""))
        pad = " " * (len(when) + len(str(e.get("device"))) + 3)   # output lines up under the prompt,
        kind = e.get("kind")
        if kind == "cmd":
            rows.append(f"{when} {e.get('device')}: {e.get('prompt', '')}{e.get('text', '')}")
        elif kind == "gap":
            rows.append(f"{when} {e.get('device')}: [{e.get('text', 'some lines may be missing')}]")
        elif kind == "out" and (e.get("error") or a.output):
            for line in str(e.get("text", "")).splitlines():
                if a.output or line.lstrip().startswith(("%", "^")):
                    rows.append(f"{pad}{line}")          # so IOS's ^ marks the right letter
    if not rows:
        print("Nothing to show (try --all or --output)." if entries else
              "Nothing typed yet. The log fills while `ciscopktrewind start` is running.")
    for row in rows[-a.n:] if a.n else rows:
        print(row)
    if damaged:
        print(f"({damaged} damaged log line(s) skipped)")
    return 0


def _quoted(cmds):
    from .lab import _quoted as q
    return q(list(cmds))


def _cmd_undo(a, store: SnapshotStore) -> int:
    from .lab import NothingToUndo, choose_undo, local_time, utc_now
    lab, close = _connect_lab()
    try:
        state = lab.read_lab()
        lab_id = _lab_id(store, state)
        try:
            choice = choose_undo(store.timeline(lab_id), a.target)
        except NothingToUndo as exc:
            msg = str(exc)
            print(f"{msg[0].upper()}{msg[1:]}.")
            return 1
        e, device = choice.entry, choice.entry["device"]
        here = dict(state.devices).get(device)
        if here is None:
            print(f"{device} isn't in the lab any more, so it can only come back with rewind.")
            return 1
        target = store.load(here.identity, e["from"])
        when = local_time(e.get("at", ""))
        print(f"Undo one change: only {device} is touched. {device} goes back to how it was just before {when}.")
        if choice.also_reverts:
            print(f"This also takes back {len(choice.also_reverts)} later change(s) on {device}: "
                  + ", ".join(str(n) for n in choice.also_reverts) + ".")
        t = lab.device(device)
        preview = restore(t, target, store, dry_run=True)
        if preview.outcome == "nothing-to-do":
            print(f"{device} is already back to that state.")
        else:
            _print_steps(preview.plan)
            if not a.yes:
                if not sys.stdin.isatty():
                    print("Not a terminal: add --yes to undo without asking.", file=sys.stderr)
                    return 1
                if input("Type 'yes' to continue: ").strip().lower() != "yes":
                    print("Cancelled: nothing was changed.")
                    return 1
        _take_save_point(lab, store, lab_id, state, "before undo")
        r = restore(t, target, store, source="ciscopktrewind undo")
        ok = r.outcome in ("verified", "nothing-to-do")
        for n in (choice.number, *choice.also_reverts):
            store.append_timeline(lab_id, {"at": utc_now(), "kind": "undo", "device": device,
                                           "key": device_key(here.identity), "undoes": n, "to": target.id,
                                           "result": "checked" if ok else r.outcome})
        if ok:
            print(f"{device} is back to how it was just before {when} (checked).")
            return 0
        print(f"Undo didn't finish cleanly: {r.detail}")
        for c in r.rejected:
            print(f"  rejected by the device: {redact(c.command)}")
        return 1
    finally:
        close()


# --- save points and rewind ------------------------------------------------------


def _take_save_point(lab, store: SnapshotStore, lab_id: str, state, reason: str) -> dict:
    """Save the whole lab (Packet Tracer's own file format) into the private store."""
    from .lab import utc_now
    data = lab.save_to_bytes()
    devices = {}
    for name, st in state.devices:
        snap = new_snapshot(st.config_text, st.vlans or (), st.identity, source=f"save point: {reason}")
        store.save(snap)
        devices[name] = snap.id
    m = store.save_checkpoint(lab_id, data, reason=reason, at=utc_now(), devices=devices)
    store.append_timeline(lab_id, {"at": m["at"], "kind": "savepoint", "device": "lab", "name": m["name"],
                                   "summary": f"save point: whole lab ({reason})", "ours": True})
    return m


def _cmd_save(a, store: SnapshotStore) -> int:
    from .lab import local_time
    lab, close = _connect_lab()
    try:
        state = lab.read_lab()
        m = _take_save_point(lab, store, _lab_id(store, state), state, "saved by you")
    finally:
        close()
    t = local_time(m["at"])
    print(f"Saved the whole lab at {t}. Rewind to it any time with: ciscopktrewind rewind {t[:5]}")
    return 0


def _pick_save_point(points: list[dict], when: str) -> dict | None:
    from .lab import local_time
    if when.isdigit() and 1 <= int(when) <= len(points):
        return list(reversed(points))[int(when) - 1]           # numbers as `rewind` lists them
    matches = [p for p in points if local_time(p["at"]).startswith(when)]
    return matches[-1] if matches else None


def _cmd_rewind(a, store: SnapshotStore) -> int:
    from pathlib import Path
    from .lab import local_time, utc_now
    from .plan import diff_is_empty
    lab, close = _connect_lab()
    try:
        state = lab.read_lab()
        lab_id = _lab_id(store, state)
        points = store.checkpoints(lab_id)
        if not points:
            print("No save points yet. They're taken by `ciscopktrewind start`, or now with: ciscopktrewind save")
            return 1
        if a.when is None:
            print("Save points (newest first):")
            for i, p in enumerate(reversed(points), 1):
                print(f"  {i:>2}  {local_time(p['at'])}  ({p['reason']})")
            print(f"Rewind with: ciscopktrewind rewind {local_time(points[-1]['at'])[:5]}   (or a number)")
            return 0
        point = _pick_save_point(points, a.when)
        if point is None:
            print(f"No save point at {a.when}. List them with: ciscopktrewind rewind")
            return 1
        when = local_time(point["at"])
        # Changes after this save point, by position in the timeline (exact even within one second).
        timeline = store.timeline(lab_id)
        at = next((i for i, e in enumerate(timeline) if e.get("kind") == "savepoint" and e.get("name") == point["name"]), -1)
        later = [e for e in timeline[at + 1:]
                 if e.get("kind") in ("change", "cable", "added", "removed") and not e.get("ours")]
        print(f"Rewind the whole lab to {when}.")
        if later:
            shown = "; ".join(f"{e.get('device')}: {e.get('summary')}" for e in later[:3])
            print(f"These {len(later)} later change(s) will also go: {shown}" + (" ..." if len(later) > 3 else ""))
        print("Your lab as it is now is kept as a save point first, so this can be rewound too.")
        if not a.yes:
            if not sys.stdin.isatty():
                print("Not a terminal: add --yes to rewind without asking.", file=sys.stderr)
                return 1
            if input("Type 'yes' to continue: ").strip().lower() != "yes":
                print("Cancelled: nothing was changed.")
                return 1
        now_point = _take_save_point(lab, store, lab_id, state, "before rewind")
        data = store.checkpoint_bytes(lab_id, point["name"])        # refuses a file that doesn't match
        active = lab.active_file()
        folder = Path(active).parent if active else store.lab_dir(lab_id) / "rewound"
        folder.mkdir(parents=True, exist_ok=True)
        stem = Path(active).stem if active else "lab"
        copy = folder / f"{stem} (rewound to {when[:5].replace(':', '-')}).pkt"
        n = 2
        while copy.exists():
            copy = folder / f"{stem} (rewound to {when[:5].replace(':', '-')}) {n}.pkt"
            n += 1
        copy.write_bytes(data)
        opened = lab.open_file(str(copy))
        after = lab.read_lab()
        here = dict(after.devices)
        checked = [name for name, sid in point["devices"].items()
                   if name in here and diff_is_empty(here[name].config_text,
                                                     store.load(here[name].identity, sid).config_text)]
        store.append_timeline(lab_id, {"at": utc_now(), "kind": "rewind", "device": "lab", "to": point["name"],
                                       "kept": now_point["name"], "ours": True,
                                       "summary": f"rewound the whole lab to {when}"})
        total = len(point["devices"])
        status = "checked" if len(checked) == total else f"only {len(checked)} of {total} routers/switches match"
        print(f"The lab is back to {when} ({status}). It's open as \"{Path(opened).name}\"; "
              f"your original file is untouched.")
        return 0 if len(checked) == total else 1
    finally:
        close()


# --- live Packet Tracer ---------------------------------------------------------


def _connect_pt(device: str):
    """(transport, close). Replaced in tests; imports packet-tracer-mcp lazily."""
    from .transports import pt_bridge
    from .transports.pt import PTTransport
    sender = pt_bridge.connect()
    return PTTransport(device, sender), sender.close


def _print_steps(p) -> None:
    """The commands that will be typed, with where they go (secrets hidden)."""
    for s in p.steps:
        where = " > ".join(s.parent)
        line = redact(s.line).replace("\n", " / ")
        print(f"  {(where + ': ') if where else ''}{line}"
              f"{f'  (+{len(s.children)} lines)' if s.children else ''}")


def _cmd_pt_snapshot(a, store: SnapshotStore) -> int:
    t, close = _connect_pt(a.device)
    try:
        st = t.read_state()
        snap = new_snapshot(st.config_text, st.vlans or (), st.identity, source="pt snapshot")
        store.save(snap)
        print(f"saved {snap.id[:12]} for {a.device} ({st.identity.model}, serial {st.identity.serial})")
        return 0
    finally:
        close()


def _cmd_pt_history(a, store: SnapshotStore) -> int:
    t, close = _connect_pt(a.device)
    try:
        ident = t.read_state().identity
    finally:
        close()
    hist = store.history(ident)
    if not hist:
        print(f"no snapshots for {a.device}")
        return 0
    print(f"{'ID':<14}{'TAKEN (UTC)':<22}{'ORIGIN':<10}SOURCE")
    for h in hist:
        print(f"{h.snapshot_id[:12]:<14}{h.taken_at:<22}{h.origin:<10}{h.source}")
    return 0


def _cmd_pt_restore(a, store: SnapshotStore) -> int:
    t, close = _connect_pt(a.device)
    try:
        ident = t.read_state().identity
        target = store.load(ident, store.resolve(ident, a.to))
        preview = restore(t, target, store, dry_run=True)
        if preview.outcome == "nothing-to-do":
            print(f"{a.device} already matches {target.id[:12]}: nothing to do")
            return 0
        print(f"To bring {a.device} back to {target.id[:12]} ({target.taken_at}, {target.source}):")
        _print_steps(preview.plan)
        if a.dry_run:
            return 0
        if target.origin == "imported" and not a.confirm_imported:
            print("this snapshot was imported, not read from a device: add --confirm-imported to restore it",
                  file=sys.stderr)
            return 1
        if not a.yes:
            if not sys.stdin.isatty():
                print("not a terminal: add --yes to restore without asking", file=sys.stderr)
                return 1
            if input(f"Type 'yes' to restore {a.device}: ").strip().lower() != "yes":
                print("cancelled: nothing was typed")
                return 1
        r = restore(t, target, store, confirm_imported=a.confirm_imported)
        v = r.verification
        print(f"{r.outcome}: {r.detail}" + (f" (safety snapshot {r.safety_snapshot_id[:12]})" if r.safety_snapshot_id else ""))
        for c in r.rejected:
            print(f"  rejected by the device: {redact(c.command)} (status {c.status})")
        if v is not None:
            for cmd in v.residual:
                print(f"  still different: {cmd}")
        return 0 if r.outcome in ("verified", "nothing-to-do") else 1
    finally:
        close()


def _cmd_pt_watch(a, store: SnapshotStore) -> int:
    """Poll each device; save a snapshot whenever its state changes."""
    import time
    from datetime import datetime

    conns = {d: _connect_pt(d) for d in a.devices}
    last: dict[str, tuple[str, str, object]] = {}
    failing: set[str] = set()
    polls = 0
    print(f"watching {', '.join(a.devices)} every {a.interval:g}s (Ctrl+C to stop)")
    try:
        while a.max_polls == 0 or polls < a.max_polls:
            polls += 1
            for dev, (t, _) in conns.items():
                try:
                    st = t.read_state()
                except TransportError as exc:
                    if dev not in failing:
                        print(f"{dev}: can't read ({exc}); retrying")
                        failing.add(dev)
                    continue
                failing.discard(dev)
                digest = state_digest(st.config_text, st.vlans or ())
                prev = last.get(dev)
                if prev and prev[0] == digest:
                    continue
                snap = new_snapshot(st.config_text, st.vlans or (), st.identity, source="pt watch")
                store.save(snap)
                stamp = datetime.now().strftime("%H:%M:%S")
                if prev is None:
                    print(f"{stamp} {dev}: starting point saved as {snap.id[:12]}")
                else:
                    changes = plan(prev[1], st.config_text,
                                   prev[2] if st.vlans is not None else None, st.vlans).steps
                    first = redact(changes[0].line).replace("\n", " / ") if changes else "VLAN table"
                    where = " > ".join(changes[0].parent) if changes else ""
                    print(f"{stamp} {dev}: {len(changes) or 1} change(s), e.g. "
                          f"{(where + ': ') if where else ''}{first}  -> saved {snap.id[:12]}")
                last[dev] = (digest, st.config_text, st.vlans)
            if a.max_polls == 0 or polls < a.max_polls:
                time.sleep(a.interval)
    except KeyboardInterrupt:
        print("stopped")
    finally:
        for _, close in conns.values():
            close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ciscopktrewind", description="Snapshots and verified rollback for Cisco IOS configs.")
    sub = ap.add_subparsers(dest="command", required=True)

    su = sub.add_parser("setup", help="check Packet Tracer, install the extension, connect")
    su.add_argument("--yes", action="store_true", help="install the extension without asking")
    su.add_argument("--repair", action="store_true", help="reinstall the tested extension build")
    su.set_defaults(func=_cmd_setup)
    st = sub.add_parser("status", help="is everything connected?")
    st.set_defaults(func=_cmd_status)

    s = sub.add_parser("snapshot", help="save a `show running-config` as a snapshot")
    s.add_argument("file", help="config text file, or - for stdin")
    s.add_argument("--device", required=True)
    s.set_defaults(func=_cmd_snapshot)

    h = sub.add_parser("history", help="numbered list of changes in the open lab (or --device for paste mode)")
    h.add_argument("filter", nargs="?", help="only this device")
    h.add_argument("--device", help="paste mode: a device saved with `snapshot`")
    h.add_argument("-n", type=int, default=20, help="how many lines (default 20)")
    h.set_defaults(func=_cmd_history)

    sa = sub.add_parser("start", help="watch every device in the open lab")
    sa.add_argument("--interval", type=float, default=1.0, help="seconds between checks (default 1)")
    sa.add_argument("--max-polls", type=int, default=0, help=argparse.SUPPRESS)
    sa.add_argument("--save-quiet", type=float, default=30.0, help=argparse.SUPPRESS)
    sa.add_argument("--save-every", type=float, default=300.0, help=argparse.SUPPRESS)
    sa.add_argument("--no-log", action="store_true", help="don't log what is typed in the CLI tabs")
    sa.set_defaults(func=_cmd_start)

    un = sub.add_parser("undo", help="undo the last change (or: undo R1, undo 6)")
    un.add_argument("target", nargs="?", help="a device name or a number from history")
    un.add_argument("--yes", action="store_true", help="don't ask first")
    un.set_defaults(func=_cmd_undo)

    lg = sub.add_parser("log", help="what was typed in the CLI tabs (passwords hidden)")
    lg.add_argument("device", nargs="?", help="only this device")
    lg.add_argument("-n", type=int, default=40, help="how many lines (default 40, 0 = all)")
    lg.add_argument("--output", action="store_true", help="also show what the devices printed")
    lg.add_argument("--all", action="store_true", help="also show text from before watching began")
    lg.set_defaults(func=_cmd_log)

    sv = sub.add_parser("save", help="take a save point of the whole lab now")
    sv.set_defaults(func=_cmd_save)

    rw = sub.add_parser("rewind", help="take the whole lab back to a save point (no time: list them)")
    rw.add_argument("when", nargs="?", help="a time like 18:14, or a number from the list")
    rw.add_argument("--yes", action="store_true", help="don't ask first")
    rw.set_defaults(func=_cmd_rewind)

    sh = sub.add_parser("show", help="print a snapshot (secrets hidden)")
    sh.add_argument("id")
    sh.add_argument("--device", required=True)
    sh.add_argument("--show-secrets", action="store_true")
    sh.set_defaults(func=_cmd_show)

    for name, func, helptext in (("diff", _cmd_diff, "what differs from a snapshot"),
                                 ("plan", _cmd_plan, "commands to paste to get back to a snapshot")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("current", help="the device's current `show running-config`, or - for stdin")
        p.add_argument("--to", required=True, help="snapshot id (6+ characters)")
        p.add_argument("--device", required=True)
        if name == "plan":
            p.add_argument("--show-secrets", action="store_true")
        p.set_defaults(func=func)
    pt = sub.add_parser("pt", help="live Packet Tracer (needs ciscopktrewind[pt])")
    ptsub = pt.add_subparsers(dest="pt_command", required=True)
    ps = ptsub.add_parser("snapshot", help="save a device's current state")
    ps.add_argument("device")
    ps.set_defaults(func=_cmd_pt_snapshot)
    ph = ptsub.add_parser("history", help="list a device's snapshots")
    ph.add_argument("device")
    ph.set_defaults(func=_cmd_pt_history)
    pr = ptsub.add_parser("restore", help="bring a device back to a snapshot, then verify")
    pr.add_argument("device")
    pr.add_argument("--to", required=True, help="snapshot id (6+ characters)")
    pr.add_argument("--dry-run", action="store_true", help="show the plan, type nothing")
    pr.add_argument("--yes", action="store_true", help="don't ask before typing")
    pr.add_argument("--confirm-imported", action="store_true", help="allow restoring a pasted snapshot")
    pr.set_defaults(func=_cmd_pt_restore)
    pw = ptsub.add_parser("watch", help="snapshot automatically whenever a config changes")
    pw.add_argument("devices", nargs="+")
    pw.add_argument("--interval", type=float, default=1.0, help="seconds between checks (default 1)")
    pw.add_argument("--max-polls", type=int, default=0, help=argparse.SUPPRESS)
    pw.set_defaults(func=_cmd_pt_watch)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args, SnapshotStore())
    except (StoreError, ConfigParseError, UnsafePlanError, TransportError, RestoreRefused, OSError) as exc:
        print(f"ciscopktrewind: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
