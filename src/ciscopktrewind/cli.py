"""`ciscopktrewind` command line (paste mode).

Save a `show running-config` you copied from any IOS device, then later get the
exact commands that take the device back to it:

    ciscopktrewind snapshot working.txt --device R1
    ciscopktrewind history --device R1
    ciscopktrewind diff now.txt --to 3f9a1c --device R1
    ciscopktrewind plan now.txt --to 3f9a1c --device R1      # paste the output into the CLI

Live Packet Tracer (needs `pip install 'ciscopktrewind[pt]'` and PT's MCP Control Center open):

    ciscopktrewind pt watch R1 SW1           # snapshot automatically whenever a config changes
    ciscopktrewind pt history R1
    ciscopktrewind pt restore R1 --to 3f9a1c # shows the plan, asks, types it, verifies

FILE may be "-" for standard input. Output never shows secrets unless you pass
--show-secrets.
"""

from __future__ import annotations

import argparse
import re
import sys

from .model import DeviceIdentity
from .parse import ConfigParseError
from .plan import UnsafePlanError, plan
from .redact import redact
from .apply import RestoreRefused, restore
from .normalize import state_digest
from .store import SnapshotStore, StoreError, new_snapshot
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

    s = sub.add_parser("snapshot", help="save a `show running-config` as a snapshot")
    s.add_argument("file", help="config text file, or - for stdin")
    s.add_argument("--device", required=True)
    s.set_defaults(func=_cmd_snapshot)

    h = sub.add_parser("history", help="list a device's snapshots")
    h.add_argument("--device", required=True)
    h.set_defaults(func=_cmd_history)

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
