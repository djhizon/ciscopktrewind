"""`ciscopktrewind` command line (paste mode).

Save a `show running-config` you copied from any IOS device, then later get the
exact commands that take the device back to it:

    ciscopktrewind snapshot working.txt --device R1
    ciscopktrewind history --device R1
    ciscopktrewind diff now.txt --to 3f9a1c --device R1
    ciscopktrewind plan now.txt --to 3f9a1c --device R1      # paste the output into the CLI

The whole open lab in Packet Tracer (see README):

    ciscopktrewind start                     # watch every device (or: start --background)
    ciscopktrewind history
    ciscopktrewind undo                      # also: undo R1, undo 6, redo
    ciscopktrewind save --name "before vlans"
    ciscopktrewind rewind "before vlans"

Every command takes --json (one object: {"v":1,"ok","code","name",...}); exit codes are
in codes.py. `python -m ciscopktrewind` works too.

FILE may be "-" for standard input. Output never shows secrets unless you pass
--show-secrets.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import sys

from . import api, codes
from .model import DeviceIdentity
from .parse import ConfigParseError
from .plan import UnsafePlanError, plan
from .redact import redact
from .apply import RestoreRefused, restore
from .normalize import state_digest
from .store import BusyError, SnapshotStore, StoreError, new_snapshot
from .transports import TransportError, paste

_HOSTNAME = re.compile(r"^hostname (\S+)", re.MULTILINE)


def decode_text(data: bytes, where: str = "the file") -> str:
    """Config text from a file or a paste: UTF-8 (with or without a BOM), or UTF-16/32 with a
    BOM (PowerShell's `>` writes UTF-16), or UTF-16 without one (every other byte NUL)."""
    import codecs
    for bom, enc in ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
                     (codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF16_LE, "utf-16"),
                     (codecs.BOM_UTF16_BE, "utf-16")):
        if data.startswith(bom):
            return data.decode(enc)
    if len(data) >= 4 and data.count(b"\0") * 3 >= len(data):
        enc = "utf-16-le" if data[1:2] == b"\0" else "utf-16-be"
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"can't read {where} as text; save it as UTF-8 (in Notepad: Save as, Encoding UTF-8) "
                         "and try again") from None


def _read(path: str) -> str:
    if path == "-":
        buf = getattr(sys.stdin, "buffer", None)
        return decode_text(buf.read(), "standard input") if buf is not None else sys.stdin.read()
    with open(path, "rb") as f:
        return decode_text(f.read(), path)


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


# --- the lab commands: thin wrappers over api.py -----------------------------------
#
# Each returns an api.Result; main() renders it (text was already streamed through `out`,
# or one JSON object with --json) and exits with its code (codes.py).


def _connect_lab():
    """(PTLab, close). Replaced in tests."""
    return api._connect_lab()


def _labs():
    return _connect_lab()                      # looked up at call time, so tests can replace it


_REAL_CONNECT_LAB = _connect_lab


def _probe_labs():
    """For read-only commands: Packet Tracer only if it answers right now (no 20 s wait, no
    bridge started). A test that replaced `_connect_lab` gets its lab."""
    if _connect_lab is not _REAL_CONNECT_LAB:
        return _connect_lab()
    return api._connect_probe()


def _lab_device_names() -> list[str]:
    """Connect to Packet Tracer and list the open lab's devices (for setup/status)."""
    return api._lab_device_names()


def _ask(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _confirm(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() == "yes"
    except EOFError:                              # Ctrl+D / closed input counts as "no"
        return False


def _out(a):
    if getattr(a, "json", False):
        return None
    return lambda line: print(line, flush=True)


def _interactive(a) -> bool:
    return not getattr(a, "json", False) and sys.stdin.isatty()


def _not_a_terminal(r: api.Result, a, verb: str) -> api.Result:
    """Off a terminal a change needs --yes (or --plan): say so on stderr, as 0.2 did."""
    if r.code == codes.NEEDS_CONFIRM and not getattr(a, "json", False) and not r.data.get("cancelled") \
            and not sys.stdin.isatty():
        if getattr(a, "yes", False):
            print(f"Not a terminal: --yes alone isn't enough here; to {verb} exactly the plan shown, run the "
                  "command above that ends with --plan.", file=sys.stderr)
        else:
            print(f"Not a terminal: add --yes to {verb} without asking.", file=sys.stderr)
    return r


def _cmd_setup(a, store: SnapshotStore):
    from . import pt_setup
    if getattr(a, "json", False):
        return api.setup(a.yes, a.repair, out=None, file=a.file, diagnose=pt_setup.default_diagnose,
                         running=pt_setup.pt_running)
    return pt_setup.setup(ask=_ask, connect=_lab_device_names, assume_yes=a.yes, repair=a.repair,
                          check=lambda installs: pt_setup.findings(installs), file=a.file,
                          diagnose=pt_setup.default_diagnose, running=pt_setup.pt_running)


def _cmd_selftest(a, store: SnapshotStore):
    from . import pt_setup, selftest
    code, _report = selftest.run(_labs, print, store=store, diagnose=pt_setup.default_diagnose,
                                 running=pt_setup.pt_running, lab_id_for=api.resolve_lab)
    return code


def _cmd_status(a, store: SnapshotStore):
    from . import pt_setup
    return api.status(out=_out(a), store=store, names=lambda: _lab_device_names(),
                      diagnose=pt_setup.default_diagnose, running=pt_setup.pt_running)


class _LogFile:
    """The background watcher's log. A full disk (or any write error) must never end the watch,
    so write errors are dropped; each line is flushed so `watch.log` is current."""

    def __init__(self, path):
        self._f = open(path, "a", encoding="utf-8", errors="replace", buffering=1)

    def write(self, text):
        try:
            n = self._f.write(text)
            self._f.flush()
            return n
        except (OSError, ValueError):
            return len(text)

    def flush(self):
        with contextlib.suppress(OSError, ValueError):
            self._f.flush()

    def isatty(self):
        return False

    def reconfigure(self, **kw):
        pass


def _cmd_start(a, store: SnapshotStore):
    if a.log_file:
        sys.stdout = sys.stderr = _LogFile(a.log_file)
    if a.background:
        return api.start_background(interval=a.interval, log=not a.no_log, out=_out(a), store=store,
                                    lab_factory=_labs)
    out = _out(a)
    if out is None:
        def out(line):
            print(json.dumps({"v": 1, "line": line}), flush=True)
    return api.start(interval=a.interval, max_polls=a.max_polls, save_quiet=a.save_quiet,
                     save_every=a.save_every, log=not a.no_log, out=out, store=store, lab_factory=_labs)


def _cmd_lab_history(a, store: SnapshotStore):
    return api.history(a.filter, a.n, out=_out(a), store=store, lab_factory=_probe_labs)


def _cmd_log(a, store: SnapshotStore):
    return api.log(a.device, a.n, a.output, a.all, out=_out(a), store=store, lab_factory=_probe_labs)


def _cmd_undo(a, store: SnapshotStore):
    r = api.undo(a.target, confirm=a.yes, plan_id=a.plan, agent=a.agent or a.json,
                 ask=_confirm if _interactive(a) else None, out=_out(a), store=store, lab_factory=_labs)
    return _not_a_terminal(r, a, "undo")


def _cmd_redo(a, store: SnapshotStore):
    r = api.redo(confirm=a.yes, plan_id=a.plan, agent=a.agent or a.json,
                 ask=_confirm if _interactive(a) else None, out=_out(a), store=store, lab_factory=_labs)
    return _not_a_terminal(r, a, "redo")


def _cmd_save(a, store: SnapshotStore):
    return api.save(a.name, out=_out(a), store=store, lab_factory=_labs)


def _cmd_rewind(a, store: SnapshotStore):
    r = api.rewind(a.when, confirm=a.yes, plan_id=a.plan, ask=_confirm if _interactive(a) else None,
                   out=_out(a), store=store, lab_factory=_labs)
    return _not_a_terminal(r, a, "rewind")


def _cmd_stop(a, store: SnapshotStore):
    return api.stop(out=_out(a), store=store)


def _cmd_forget(a, store: SnapshotStore):
    r = api.forget(a.yes, ask=_confirm if _interactive(a) else None, out=_out(a), store=store, lab_factory=_probe_labs)
    if r.code == codes.NEEDS_CONFIRM and not getattr(a, "json", False) and not sys.stdin.isatty():
        print("Not a terminal: add --yes to forget without asking.", file=sys.stderr)
    return r


def _cmd_mcp(a, store: SnapshotStore):
    try:
        from . import mcp_server
    except ImportError:
        print("The MCP server isn't part of this install; reinstall: pipx install --force ciscopktrewind",
              file=sys.stderr)
        return codes.FAILED
    return mcp_server.main()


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
            # --json has no terminal to ask on (the prompt would vanish into the captured output)
            if getattr(a, "json", False) or not sys.stdin.isatty():
                print("not a terminal: add --yes to restore without asking", file=sys.stderr)
                return 1
            try:
                answer = input(f"Type 'yes' to restore {a.device}: ").strip().lower()
            except EOFError:
                answer = ""
            if answer != "yes":
                print("cancelled: nothing was typed")
                return 1
        # Bound to exactly the plan that was shown: if the device changed meanwhile, it is refused.
        r = restore(t, target, store, confirm_imported=a.confirm_imported, expected_plan_hash=preview.plan_hash)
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
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="print one JSON object (stable keys; exit code as codes.py)")
    from . import __version__
    ap = argparse.ArgumentParser(prog="ciscopktrewind", description="Undo for Cisco Packet Tracer labs.")
    ap.add_argument("--json", action="store_true", default=False, help=argparse.SUPPRESS)
    ap.add_argument("--version", "-V", action="version", version=f"ciscopktrewind {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    def cmd(name, **kw):
        return sub.add_parser(name, parents=[common], **kw)

    su = cmd("setup", help="check Packet Tracer, install the extension, connect")
    su.add_argument("--yes", action="store_true", help="install the extension without asking")
    su.add_argument("--file", help="a MCP-Control-Center .pts you downloaded yourself (checked before use)")
    su.add_argument("--repair", action="store_true", help="reinstall the tested extension build")
    su.set_defaults(func=_cmd_setup)
    st = cmd("status", help="is everything connected?")
    st.set_defaults(func=_cmd_status)
    stt = cmd("selftest", help="check every step on this Packet Tracer and write a report to send the maintainer")
    stt.set_defaults(func=_cmd_selftest)

    s = cmd("snapshot", help="save a `show running-config` as a snapshot")
    s.add_argument("file", help="config text file, or - for stdin")
    s.add_argument("--device", required=True)
    s.set_defaults(func=_cmd_snapshot)

    h = cmd("history", help="numbered list of changes in the open lab (or --device for paste mode)")
    h.add_argument("filter", nargs="?", help="only this device")
    h.add_argument("--device", help="paste mode: a device saved with `snapshot`")
    h.add_argument("-n", type=int, default=20, help="how many lines (default 20)")
    h.set_defaults(func=_cmd_history)

    sa = cmd("start", help="watch every device in the open lab")
    sa.add_argument("--interval", type=float, default=1.0, help="seconds between checks (default 1)")
    sa.add_argument("--background", action="store_true", help="keep watching after this window closes")
    sa.add_argument("--max-polls", type=int, default=0, help=argparse.SUPPRESS)
    sa.add_argument("--save-quiet", type=float, default=30.0, help=argparse.SUPPRESS)
    sa.add_argument("--save-every", type=float, default=300.0, help=argparse.SUPPRESS)
    sa.add_argument("--log-file", help=argparse.SUPPRESS)
    sa.add_argument("--no-log", action="store_true", help="don't log what is typed in the CLI tabs")
    sa.set_defaults(func=_cmd_start)

    sp = cmd("stop", help="stop the background watcher")
    sp.set_defaults(func=_cmd_stop)

    un = cmd("undo", help="undo the last change (or: undo R1, undo 6)")
    un.add_argument("target", nargs="?", help="a device name or a number from history")
    un.add_argument("--yes", action="store_true", help="don't ask first")
    un.add_argument("--plan", help="apply exactly the plan with this id (printed by a preview)")
    un.add_argument("--agent", action="store_true",
                    help="called by a program: never undo a change typed in a CLI tab without its number")
    un.set_defaults(func=_cmd_undo)

    rd = cmd("redo", help="bring back what the last undo took back")
    rd.add_argument("--yes", action="store_true", help="don't ask first")
    rd.add_argument("--plan", help="apply exactly the plan with this id (printed by a preview)")
    rd.add_argument("--agent", action="store_true", help=argparse.SUPPRESS)
    rd.set_defaults(func=_cmd_redo)

    lg = cmd("log", help="what was typed in the CLI tabs (passwords hidden)")
    lg.add_argument("device", nargs="?", help="only this device")
    lg.add_argument("-n", type=int, default=40, help="how many lines (default 40, 0 = all)")
    lg.add_argument("--output", action="store_true", help="also show what the devices printed")
    lg.add_argument("--all", action="store_true", help="also show text from before watching began")
    lg.set_defaults(func=_cmd_log)

    sv = cmd("save", help="take a save point of the whole lab now")
    sv.add_argument("--name", help="a name to rewind to later (kept until you forget the lab)")
    sv.set_defaults(func=_cmd_save)

    rw = cmd("rewind", help="take the whole lab back to a save point (no time: list them)")
    rw.add_argument("when", nargs="?", help="a number from the list, a time like 18:14, or a save point name")
    rw.add_argument("--yes", action="store_true", help="don't ask first")
    rw.add_argument("--plan", help="apply exactly the plan with this id (printed by a preview)")
    rw.set_defaults(func=_cmd_rewind)

    fg = cmd("forget", help="delete everything recorded for this lab")
    fg.add_argument("--yes", action="store_true", help="don't ask first")
    fg.set_defaults(func=_cmd_forget)

    mc = cmd("mcp", help="run the MCP server on stdin/stdout (for AI assistants)")
    mc.set_defaults(func=_cmd_mcp)

    sh = cmd("show", help="print a snapshot (secrets hidden)")
    sh.add_argument("id")
    sh.add_argument("--device", required=True)
    sh.add_argument("--show-secrets", action="store_true")
    sh.set_defaults(func=_cmd_show)

    for name, func, helptext in (("diff", _cmd_diff, "what differs from a snapshot"),
                                 ("plan", _cmd_plan, "commands to paste to get back to a snapshot")):
        p = cmd(name, help=helptext)
        p.add_argument("current", help="the device's current `show running-config`, or - for stdin")
        p.add_argument("--to", required=True, help="snapshot id (6+ characters)")
        p.add_argument("--device", required=True)
        if name == "plan":
            p.add_argument("--show-secrets", action="store_true")
        p.set_defaults(func=func)
    pt = cmd("pt", help="one device in live Packet Tracer")
    ptsub = pt.add_subparsers(dest="pt_command", required=True)
    ps = ptsub.add_parser("snapshot", parents=[common], help="save a device's current state")
    ps.add_argument("device")
    ps.set_defaults(func=_cmd_pt_snapshot)
    ph = ptsub.add_parser("history", parents=[common], help="list a device's snapshots")
    ph.add_argument("device")
    ph.set_defaults(func=_cmd_pt_history)
    pr = ptsub.add_parser("restore", parents=[common], help="bring a device back to a snapshot, then verify")
    pr.add_argument("device")
    pr.add_argument("--to", required=True, help="snapshot id (6+ characters)")
    pr.add_argument("--dry-run", action="store_true", help="show the plan, type nothing")
    pr.add_argument("--yes", action="store_true", help="don't ask before typing")
    pr.add_argument("--confirm-imported", action="store_true", help="allow restoring a pasted snapshot")
    pr.set_defaults(func=_cmd_pt_restore)
    pw = ptsub.add_parser("watch", parents=[common], help="snapshot automatically whenever a config changes")
    pw.add_argument("devices", nargs="+")
    pw.add_argument("--interval", type=float, default=1.0, help="seconds between checks (default 1)")
    pw.add_argument("--max-polls", type=int, default=0, help=argparse.SUPPRESS)
    pw.set_defaults(func=_cmd_pt_watch)
    return ap


def _reconfigure() -> None:
    """Never crash on a character the console can't show (Windows code pages)."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError, io.UnsupportedOperation):
            stream.reconfigure(errors="replace")


def _err(text: str) -> None:
    """stderr, never raising (a closed or full stream mustn't hide the exit code)."""
    with contextlib.suppress(OSError, ValueError):
        print(text, file=sys.stderr)


def _error_code(exc: BaseException) -> int:
    from .transports.pt import DeviceNameError
    if isinstance(exc, BusyError):
        return codes.BUSY
    if isinstance(exc, DeviceNameError):
        return codes.USAGE
    if isinstance(exc, TransportError):
        return codes.UNREACHABLE
    return codes.FAILED


def _emit_json(code: int, data: dict, lines) -> None:
    body = {"v": 1, "ok": code == codes.OK, "code": code, "name": codes.NAMES.get(code, str(code))}
    body.update({k: v for k, v in data.items() if k not in body})
    body["lines"] = [redact(str(x)) for x in lines]
    print(json.dumps(body, sort_keys=False))      # ASCII only: survives any console code page


_ERRORS = (StoreError, ConfigParseError, UnsafePlanError, TransportError, RestoreRefused, OSError, ValueError)


def main(argv: list[str] | None = None) -> int:
    _reconfigure()
    args = build_parser().parse_args(argv)
    as_json = bool(getattr(args, "json", False))
    if as_json and getattr(args, "show_secrets", False):
        print("ciscopktrewind: error: --json never includes secrets; drop --show-secrets", file=sys.stderr)
        return codes.USAGE
    if as_json and args.func is _cmd_mcp:
        print("ciscopktrewind: error: mcp speaks JSON-RPC on stdout; drop --json", file=sys.stderr)
        return codes.USAGE
    if args.func not in _STORE_PYTHON_OK:
        from . import compat
        if compat.is_store_python(sys.executable, getattr(sys, "_base_executable", "") or ""):
            if as_json:
                _emit_json(codes.USAGE, {"error": compat.STORE_PYTHON_FIX}, [])
            else:
                _err(f"ciscopktrewind: error: this is the Microsoft Store's Python, which doesn't work. "
                     f"{compat.STORE_PYTHON_FIX}")
            return codes.USAGE
    captured = io.StringIO()
    try:
        if as_json and args.func not in _API_COMMANDS:
            with contextlib.redirect_stdout(captured):
                r = args.func(args, SnapshotStore())
        else:
            r = args.func(args, SnapshotStore())
    except _ERRORS as exc:
        code = _error_code(exc)
        msg = redact(api.disk_message(exc) if isinstance(exc, OSError) else str(exc))
        if as_json:
            _emit_json(code, {"error": msg}, captured.getvalue().splitlines())
        else:
            _err(f"ciscopktrewind: error: {msg}")
        return code
    except (KeyboardInterrupt, EOFError):
        if as_json:
            _emit_json(codes.FAILED, {"error": "cancelled"}, captured.getvalue().splitlines())
        else:
            _err("\nCancelled. Check where things stand with: ciscopktrewind status")
        return codes.FAILED
    if isinstance(r, api.Result):
        if as_json:
            _emit_json(r.code, r.data, r.lines)
        elif r.data.get("error"):
            _err(f"ciscopktrewind: error: {redact(str(r.data['error']))}")
        return r.code
    code = int(r or 0)
    if as_json:
        _emit_json(code, {}, captured.getvalue().splitlines())
    return code


_STORE_PYTHON_OK = (_cmd_setup, _cmd_status, _cmd_selftest)   # these report it instead of refusing
_API_COMMANDS = (_cmd_status, _cmd_start, _cmd_lab_history, _cmd_log, _cmd_undo, _cmd_redo, _cmd_save,
                 _cmd_rewind, _cmd_stop, _cmd_forget, _cmd_mcp)
# `selftest` prints its own report, so --json captures it into "lines" like the paste-mode commands


if __name__ == "__main__":
    sys.exit(main())
