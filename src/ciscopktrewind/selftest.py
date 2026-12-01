"""`ciscopktrewind selftest`: one command any student can run and send to the maintainer.

What it checks, in order, and what it leaves behind:
  1. versions (the same rows as `status`);
  2. the connection to Packet Tracer (with the staged diagnosis when it fails);
  3. one read of the open lab, fast and full tier: time, device counts, size;
  4. a save point of the whole lab (fileSaveToBytes), labelled "selftest-<time>", BEFORE
     anything changes. Without it nothing is changed;
  5. in the open lab: two throwaway devices, SELFTEST-PC and SELFTEST-SRV (booted at once),
     then a known set of changes on them (IP address, gateway, DNS record, cable, rename).
     Each change must be seen in a fresh read, taken back through apply.restore_facts /
     apply.apply_topology (exactly what `undo` uses), and read back as before;
  6. the two devices are removed again, and every OTHER device, cable and note must read
     exactly as before (configs byte for byte, settings, canvas).
On any failure it keeps going where that's safe (the throwaway devices are always removed)
and ends with the command that puts the lab back: ciscopktrewind rewind <the save point>.

The report never holds tokens, passwords, or user names in paths (the home folder is "~").
It's written to a file whose path is printed: "Send this file to the maintainer: <path>".
Every Packet Tracer touch goes through the lab object, so tests use a fake lab.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from . import codes

PC, SRV, PC_RENAMED = "SELFTEST-PC", "SELFTEST-SRV", "SELFTEST-PC2"
PC_TYPE, PC_MODEL = 8, "PC-PT"
SRV_TYPE, SRV_MODEL = 9, "Server-PT"
CROSS_OVER = 8101                       # PC to server: a cross-over cable
TEST_IP, TEST_MASK, TEST_GW = "192.0.2.10", "255.255.255.0", "192.0.2.1"   # TEST-NET-1: never a real lab's
DNS_NAME, DNS_IP = "selftest", "192.0.2.20"
SEND = "Send this file to the maintainer: {path}"


# --- redaction --------------------------------------------------------------------------

_USER_DIR = re.compile(r"(?i)((?:[A-Z]:)?[\\/](?:Users|home)[\\/])[^\\/\s\"']+")
_QUERY_TOKEN = re.compile(r"([?&](?:t|token)=)[^&\s\"']+")
_LONG_SECRET = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{32,}(?![A-Za-z0-9_\-])")


def redact_report(text: str, home: str | None = None) -> str:
    """Hide what a report must not carry: the home folder (-> "~"), other user folders,
    tokens (query strings, any 32+ character key-like word) and IOS secret lines."""
    from .redact import redact
    if home is None:
        try:
            home = str(Path.home())
        except (RuntimeError, KeyError):
            home = ""
    if home and len(home) > 1:
        for h in {home, home.replace("\\", "/"), home.replace("/", "\\")}:
            text = text.replace(h, "~")
    text = _USER_DIR.sub(r"\1<user>", text)
    text = _QUERY_TOKEN.sub(r"\1<hidden>", text)
    text = _LONG_SECRET.sub("<hidden>", text)
    return redact(text)


# --- the report ---------------------------------------------------------------------------

class _Report:
    def __init__(self, out: Callable[[str], None], home: str | None):
        self.out, self.home = out, home
        self.lines: list[str] = []
        self.passed = 0
        self.failed: list[str] = []

    def line(self, text: str = "") -> None:
        text = redact_report(text, self.home)
        self.lines.append(text)
        self.out(text)

    def check(self, name: str, ok: bool, detail: str = "", secs: float | None = None) -> bool:
        took = f" ({secs:.2f} s)" if secs is not None else ""
        self.line(f"  {'PASS' if ok else 'FAIL'}  {name}{took}" + (f": {detail}" if detail else ""))
        if ok:
            self.passed += 1
        else:
            self.failed.append(name)
        return ok

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


# --- the lab ------------------------------------------------------------------------------

def _default_lab():
    from .transports import pt_bridge
    from .transports.pt import PTLab
    sender = pt_bridge.connect()
    return PTLab(sender), sender.close


def _pt_add_device(lab, dev_type: int, model: str, name: str, x: float, y: float) -> None:
    """Add a device to the open lab, name it and skip its boot. PTLab has no Op for adding
    (undo never adds a device), so this one call is selftest's own; values go through _js."""
    from .transports import TransportError
    from .transports.pt_js import _js
    js = ("var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();"
          f"var dn=lw.addDevice({_js(int(dev_type))},{_js(model)},{_js(float(x))},{_js(float(y))});"
          "var d=dn?ipc.network().getDevice(dn):null;"
          "if(!d){reportResult(JSON.stringify({ok:false}));}else{"
          f"d.setName({_js(name)});if(d.isBooting&&d.isBooting()){{d.skipBoot();}}"
          "reportResult(JSON.stringify({ok:true,name:String(d.getName())}));}")
    got = lab._call(js, 30)
    if not isinstance(got, dict) or not got.get("ok") or got.get("name") != name:
        raise TransportError(f"Packet Tracer didn't add {name}")


def _add_device(lab, dev_type, model, name, x, y) -> None:
    adder = getattr(lab, "selftest_add_device", None)        # fakes (and a future transport)
    if callable(adder):
        adder(dev_type, model, name, x, y)
    else:
        _pt_add_device(lab, dev_type, model, name, x, y)


def _lab_id(store, state) -> str:
    from .model import DeviceIdentity
    from .store import device_key
    keys = [device_key(st.identity) for _, st in state.devices]
    keys += [device_key(DeviceIdentity(model, serial, name)) for name, model, serial in state.others]
    names = [n for n, _ in state.devices] + [o[0] for o in state.others]
    return store.lab_for(keys, names)


def _size(state) -> int:
    n = sum(len(st.config_text.encode("utf-8")) for _, st in state.devices)
    n += sum(len(json.dumps(list(st.facts), default=str)) for _, st in state.hosts)
    return n


def _counts(state) -> str:
    topo = state.topology
    return (f"{len(state.devices)} routers/switches, {len(state.hosts)} PCs/servers, "
            f"{len(topo.links) if topo is not None else len(state.links)} cables")


def _timed(fn):
    t0 = time.monotonic()
    value = fn()
    return value, time.monotonic() - t0


def _hash(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _others(state, skip: set[str]) -> tuple[dict[str, str], dict[str, str]]:
    """({part: fingerprint}, {part: plain name}) for everything in the lab except the devices
    whose key is in `skip` (and the cables touching them)."""
    from . import facts as factsmod
    from .store import device_key
    fp, names = {}, {}
    for name, st in state.devices:
        k = "config:" + device_key(st.identity)
        fp[k] = _hash([st.config_text, [[v.number, v.name] for v in (st.vlans or ())]])
        names[k] = f"{name}'s configuration"
    for name, st in state.hosts:
        dk = device_key(st.identity)
        if dk in skip:
            continue
        vol = factsmod.volatile_keys(tuple(st.facts))
        fp["facts:" + dk] = _hash([[k, v] for k, v in st.facts if k not in vol])
        names["facts:" + dk] = f"{name}'s settings"
    topo = state.topology
    if topo is not None:
        for d in topo.devices:
            if d.key in skip:
                continue
            fp["device:" + d.key] = _hash([d.name, d.model, d.serial, d.x, d.y, d.power])
            names["device:" + d.key] = f"{d.name} on the canvas"
        for lk in topo.links:
            if lk.a_key in skip or lk.b_key in skip:
                continue
            k = f"link:{lk.a_key}:{lk.a_port}:{lk.b_key}:{lk.b_port}"
            fp[k] = lk.cable
            names[k] = f"a cable ({lk.a_port} to {lk.b_port})"
        for n in topo.notes:
            fp["note:" + n.id] = _hash([n.text, n.x, n.y])
            names["note:" + n.id] = "a note on the canvas"
        fp["description"] = _hash(topo.description)
        names["description"] = "the lab's description"
    return fp, names


def _find_dev(topo, name: str | None = None, key: str | None = None):
    for d in (topo.devices if topo is not None else ()):
        if (key is not None and d.key == key) or (key is None and d.name == name):
            return d
    return None


def _host(state, key: str):
    from .store import device_key
    for name, st in state.hosts:
        if device_key(st.identity) == key:
            return name, st
    return None, None


def _port(st, prefer: str = "FastEthernet0") -> str | None:
    ports = sorted({k.split(".")[1] for k, _ in st.facts if k.startswith("port.") and k.endswith(".ip")})
    if prefer in ports:
        return prefer
    return ports[0] if ports else None


# --- one selftest -----------------------------------------------------------------------------

class _Run:
    def __init__(self, lab, rep: _Report, scratch, add):
        self.lab, self.rep, self.scratch, self.add = lab, rep, scratch, add
        self.pc = self.srv = None           # TopoDevice of each throwaway device, once added

    def read(self, tier: str = "full"):
        return self.lab.read_lab(tier=tier)

    def facts_case(self, title: str, dev, sets: list[tuple[str, object]], tier: str = "fast") -> None:
        from . import apply as applymod
        from . import facts as factsmod
        rep = self.rep
        try:
            st0 = _host(self.read(tier), dev.key)[1]
            if st0 is None:
                rep.check(title, False, f"{dev.name} wasn't in the read")
                return
            before = dict(st0.facts)
            changes = tuple(factsmod.FactChange(k, before.get(k), v) for k, v in sets)
            ops = factsmod.to_ops(dev.key, dev.name, dev.serial, changes, tuple(st0.facts))
            t0 = time.monotonic()
            results = [self.lab.run(op) for op in ops]
            made = all(r.outcome == "applied" for r in results)
            rep.check(f"{title}: made", made, "" if made else "; ".join(f"{r.outcome} {r.detail}".strip()
                                                                         for r in results), time.monotonic() - t0)
            st1 = _host(self.read(tier), dev.key)[1]
            seen = tuple(c for c in factsmod.diff(tuple(st0.facts), tuple(st1.facts), st1.unread)
                         if c.key in dict(sets)) if st1 is not None else ()
            seen_ok = st1 is not None and not factsmod.verify(changes, tuple(st1.facts)) and \
                {c.key for c in seen} == set(dict(sets))
            rep.check(f"{title}: seen", seen_ok, "" if seen_ok else "the change didn't show in a fresh read")
            if not seen:
                return
            r, secs = _timed(lambda: applymod.restore_facts(self.lab, dev.name, seen, self.scratch, key=dev.key))
            rep.check(f"{title}: undone", r.ok, r.detail, secs)
            st2 = _host(self.read(tier), dev.key)[1]
            now = dict(st2.facts) if st2 is not None else {}
            back = st2 is not None and all(now.get(k) == before.get(k) for k, _ in sets)
            rep.check(f"{title}: back as before", back, "" if back else "still different after the undo")
        except Exception as exc:                 # noqa: BLE001 - keep going: the devices are throwaway
            rep.check(title, False, f"stopped: {exc}")

    def topo_case(self, title: str, op, kind: str, involves: str) -> bool:
        """Make one canvas change with `op`, see it as a `kind` change involving device key
        `involves`, take it back with apply_topology and check the canvas is as before."""
        from . import apply as applymod
        from . import topology as topomod
        rep = self.rep
        try:
            t0 = self.read("fast").topology
            r, secs = _timed(lambda: self.lab.run(op))
            rep.check(f"{title}: made", r.outcome == "applied", "" if r.outcome == "applied"
                      else f"{r.outcome} {r.detail}".strip(), secs)
            t1 = self.read("fast").topology
            found = [c for c in topomod.diff(t0, t1) if c.kind == kind and
                     involves in (c.device_key, c.before.get("b_key"), c.after.get("b_key"),
                                  c.before.get("key"), c.after.get("key"))]
            rep.check(f"{title}: seen", bool(found), "" if found else "the change didn't show in a fresh read")
            if not found:
                return False
            res, secs = _timed(lambda: applymod.apply_topology(self.lab, found[0]))
            rep.check(f"{title}: undone", res.ok, res.detail, secs)
            t2 = self.read("fast").topology
            left = [c for c in topomod.diff(t0, t2)]
            rep.check(f"{title}: back as before", not left, "" if not left else
                      "; ".join(topomod.describe(c) for c in left))
            return not left
        except Exception as exc:                 # noqa: BLE001
            rep.check(title, False, f"stopped: {exc}")
            return False

    def add_devices(self) -> bool:
        rep = self.rep
        for dev_type, model, name, x, y in ((PC_TYPE, PC_MODEL, PC, 60, 60), (SRV_TYPE, SRV_MODEL, SRV, 180, 60)):
            try:
                _, secs = _timed(lambda: self.add(self.lab, dev_type, model, name, x, y))
            except Exception as exc:             # noqa: BLE001
                rep.check(f"add {name}", False, str(exc))
                continue
            rep.check(f"add {name}", True, secs=secs)
        topo = self.read("full").topology
        self.pc, self.srv = _find_dev(topo, PC), _find_dev(topo, SRV)
        ok = self.pc is not None and self.srv is not None and bool(self.pc.serial) and bool(self.srv.serial)
        rep.check("both test devices are in the lab", ok, "" if ok else "they didn't show in a fresh read")
        return ok

    def changes(self) -> None:
        from .ops import Guard, Op
        from .facts import escape_name
        pc, srv = self.pc, self.srv
        st = _host(self.read("fast"), pc.key)[1]
        sst = _host(self.read("fast"), srv.key)[1]
        port = _port(st) if st is not None else None
        sport = _port(sst) if sst is not None else None
        if port is None or sport is None:
            self.rep.check("find the test devices' network ports", False, "no port with an IP address was read")
            return
        self.facts_case("IP address on SELFTEST-PC", pc, [(f"port.{escape_name(port)}.ip", TEST_IP),
                                                          (f"port.{escape_name(port)}.mask", TEST_MASK)])
        self.facts_case("default gateway on SELFTEST-PC", pc, [("host.gateway", TEST_GW)])
        self.facts_case("DNS record on SELFTEST-SRV", srv, [(f"svc.dns.a.{escape_name(DNS_NAME)}", DNS_IP)],
                        tier="full")
        import uuid
        plug = Op(uuid.uuid4().hex, "link_create", pc.key, pc.name,
                  {"a_port": port, "b_key": srv.key, "b_name": srv.name, "b_serial": srv.serial,
                   "b_port": sport, "cable": CROSS_OVER},
                  Guard(pc.serial, (("link:" + port, ""), (f"peer_link:{srv.name}:{sport}", ""))))
        self.topo_case("cable SELFTEST-PC to SELFTEST-SRV", plug, "link-added", pc.key)
        rename = Op(uuid.uuid4().hex, "device_rename", pc.key, pc.name, {"new_name": PC_RENAMED},
                    Guard(pc.serial, ((f"name_free:{PC_RENAMED}", True),)))
        self.topo_case("rename SELFTEST-PC", rename, "device-renamed", pc.key)

    def remove_devices(self) -> list[str]:
        """Remove whichever test devices are in the lab (by key, whatever their name now).
        Returns the names of those still there afterwards."""
        import uuid
        from .ops import Guard, Op
        topo = self.read("fast").topology
        for want in (self.pc, self.srv):
            if want is None:
                continue
            d = _find_dev(topo, key=want.key)
            if d is None:
                continue
            try:
                r = self.lab.run(Op(uuid.uuid4().hex, "device_remove", d.key, d.name, {}, Guard(d.serial)))
                self.rep.check(f"remove {want.name}", r.outcome == "applied",
                               "" if r.outcome == "applied" else f"{r.outcome} {r.detail}".strip())
            except Exception as exc:             # noqa: BLE001
                self.rep.check(f"remove {want.name}", False, str(exc))
        topo = self.read("fast").topology
        return [n for n in (PC, SRV, PC_RENAMED) if _find_dev(topo, n) is not None]


def _save_point(lab, store, lab_id: str, state, label: str) -> dict:
    """The whole lab, saved like `save --name` (snapshots + manifest + a timeline line)."""
    from .model import DeviceIdentity
    from .store import device_key, new_snapshot
    data = lab.save_to_bytes()
    devices, facts_ids, keys = {}, {}, []
    for name, st in state.devices:
        snap = new_snapshot(st.config_text, st.vlans or (), st.identity, source=f"save point: {label}")
        store.save(snap)
        devices[name] = snap.id
        keys.append(device_key(st.identity))
    for name, st in state.hosts:
        if st.identity.serial and st.facts:
            snap = new_snapshot("", (), st.identity, source=f"save point: {label}", facts=tuple(st.facts))
            store.save(snap)
            facts_ids[device_key(st.identity)] = snap.id
    keys += [device_key(DeviceIdentity(m, s, n)) for n, m, s in state.others]
    topo_id = store.save_topology(lab_id, state.topology) if state.topology is not None else None
    try:
        active = lab.active_file()
    except Exception:                            # noqa: BLE001 - only for the manifest
        active = None
    at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    m = store.save_checkpoint(lab_id, data, reason="before selftest", at=at, devices=devices, label=label,
                              active_file=active, device_keys=keys, facts_ids=facts_ids, topo_id=topo_id)
    store.append_timeline(lab_id, {"at": m["at"], "kind": "savepoint", "device": "lab", "name": m["name"],
                                   "label": label, "summary": f"save point: whole lab ({label})", "ours": True})
    return m


def _default_report_dir() -> Path:
    try:
        home = Path.home()
    except (RuntimeError, KeyError):
        return Path(tempfile.gettempdir())
    downloads = home / "Downloads"
    return downloads if downloads.is_dir() else home


def run(
    lab_factory: Callable[[], object] | None = None,
    out: Callable[[str], None] = print,
    *,
    store=None,
    report_dir: str | os.PathLike | None = None,
    versions: Callable[[], list[str]] | None = None,
    diagnose: Callable[[bool | None], str] | None = None,
    running: Callable[[], bool | None] | None = None,
    add_device: Callable | None = None,
    home: str | None = None,
    now: datetime | None = None,
    lab_id_for: Callable | None = None,
) -> tuple[int, str]:
    """Run the selftest. Returns (exit code from codes.py, the redacted report text).

    `lab_factory()` returns a LabTransport (PTLab) or (lab, close); by default it connects
    to Packet Tracer. `store`: the SnapshotStore for the save point (default: the user's).
    `versions()`: the version lines (default: pt_setup.status_report's). `diagnose` /
    `running`: as for pt_setup.setup (pass pt_setup.default_diagnose / pt_setup.pt_running).
    `lab_id_for(store, state) -> lab_id`: how the CLI identifies the open lab (default: store.lab_for).
    Codes: OK all passed; FAILED something failed; UNREACHABLE no connection; REFUSED it
    didn't change the lab on purpose (watching, busy, leftovers, no save point possible)."""
    from . import __version__
    from . import pt_setup
    rep = _Report(out, home)
    stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M%S")
    rep.line(f"ciscopktrewind selftest {stamp} (ciscopktrewind {__version__})")

    rep.line("Versions:")
    try:
        lines = versions() if versions is not None else pt_setup.status_report()[0][1:]
        for ln in lines:
            rep.line(ln)
    except Exception as exc:                     # noqa: BLE001
        rep.line(f"  couldn't check versions ({exc})")

    code = _connected(lab_factory, rep, store, add_device or _add_device, stamp, diagnose, running,
                      lab_id_for or _lab_id)

    rep.line()
    total = rep.passed + len(rep.failed)
    rep.line(f"Result: {rep.passed} of {total} checks passed." if total else "Result: nothing was checked.")
    if code == codes.OK and rep.failed:
        code = codes.FAILED
    text = rep.text()
    folder = Path(report_dir) if report_dir is not None else _default_report_dir()
    path = folder / f"ciscopktrewind-selftest-{stamp}.txt"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError:
        path = Path(tempfile.gettempdir()) / path.name
        try:
            path.write_text(text, encoding="utf-8")
        except OSError as exc:
            out(f"Couldn't write the report ({exc.strerror or exc}). Copy the lines above instead.")
            return code, text
    out(SEND.format(path=path))
    return code, text


def _connected(lab_factory, rep: _Report, store, add, stamp, diagnose, running, lab_id_for) -> int:
    from . import pt_setup
    rep.line("Connection:")
    try:
        got, secs = _timed(lab_factory or _default_lab)
    except Exception as exc:                     # noqa: BLE001
        rep.check("connect to Packet Tracer", False, pt_setup.explain_unreachable(diagnose, running, exc))
        return codes.UNREACHABLE
    lab, close = got if isinstance(got, tuple) else (got, None)
    rep.check("connect to Packet Tracer", True, secs=secs)
    try:
        return _with_lab(lab, rep, store, add, stamp, lab_id_for)
    finally:
        if close is not None:
            try:
                close()
            except Exception:                    # noqa: BLE001
                pass


def _with_lab(lab, rep: _Report, store, add, stamp, lab_id_for) -> int:
    from .store import BusyError, SnapshotStore
    rep.line("Reading the lab:")
    full = None
    for tier in ("fast", "full"):
        try:
            state, secs = _timed(lambda: lab.read_lab(tier=tier))
        except Exception as exc:                 # noqa: BLE001
            rep.check(f"read the lab ({tier})", False, str(exc))
            continue
        detail = f"{_counts(state)}, about {_size(state) / 1024:.1f} KB"
        if not state.complete:
            detail += "; couldn't read: " + "; ".join(state.errors[:5])
        rep.check(f"read the lab ({tier})", state.complete, detail, secs)
        if tier == "full":
            full = state
    if full is None or not full.complete:
        rep.line("The lab couldn't be read completely, so the selftest changed nothing.")
        return codes.FAILED
    store = store if store is not None else SnapshotStore()
    try:
        lab_id = lab_id_for(store, full)
        watching = store.lock_holder(lab_id, "watch")
    except Exception as exc:                     # noqa: BLE001 - StoreError, or a resolver's own error
        rep.check("open your history folder", False, str(exc))
        return codes.FAILED
    if watching:
        rep.line("ciscopktrewind start is watching this lab, so the selftest changed nothing (its changes "
                 "would show in your history). Stop it first (Ctrl+C in its window, or: ciscopktrewind stop), "
                 "then run: ciscopktrewind selftest")
        return codes.REFUSED
    activity = False
    try:
        activity = bool(lab.modes().get("activity")) if hasattr(lab, "modes") else False
    except Exception:                            # noqa: BLE001 - unknown: fall back to the file name
        activity = False
    try:
        activity = activity or str(lab.active_file() or "").lower().endswith(".pka")
    except Exception:                            # noqa: BLE001
        pass
    if activity:
        rep.line("The open lab is a Packet Tracer activity (.pka). The selftest adds and removes devices, and "
                 "rewind is off for activities, so it changed nothing. Open an ordinary .pkt lab (a new empty "
                 "one is fine), then run: ciscopktrewind selftest")
        return codes.REFUSED
    leftover = [n for n in (PC, SRV, PC_RENAMED) if _find_dev(full.topology, n) is not None]
    if leftover:
        rep.line(f"The lab already has a device named {', '.join(leftover)} (left from an earlier selftest?), "
                 "so the selftest changed nothing. Delete it in Packet Tracer, then run: ciscopktrewind selftest")
        return codes.REFUSED
    if full.topology is None:
        rep.line("This Packet Tracer connection can't read the canvas, so the selftest changed nothing.")
        return codes.FAILED

    label = f"selftest-{stamp}"
    try:
        with store.lock(lab_id, "op"):
            rep.line("Save point:")
            try:
                m, secs = _timed(lambda: _save_point(lab, store, lab_id, full, label))
            except Exception as exc:             # noqa: BLE001
                rep.check("save point of the whole lab", False, f"{exc}; so the selftest changed nothing")
                return codes.FAILED
            rep.check("save point of the whole lab", True, f"\"{label}\", {m.get('size', 0) / 1024:.1f} KB", secs)
            return _changes(lab, rep, add, full, label)
    except BusyError:
        rep.line("Another ciscopktrewind is changing this lab right now, so the selftest changed nothing. "
                 "Wait for it to finish, then run: ciscopktrewind selftest")
        return codes.BUSY


def _changes(lab, rep: _Report, add, before_state, label: str) -> int:
    from .store import SnapshotStore
    with tempfile.TemporaryDirectory(prefix="ciscopktrewind-selftest-") as tmp:
        r = _Run(lab, rep, SnapshotStore(tmp), add)
        rep.line("Changes on throwaway devices:")
        left: list[str] = []
        try:
            if r.add_devices():
                r.changes()
        finally:
            rep.line("Cleaning up:")
            try:
                left = r.remove_devices()
            except Exception as exc:             # noqa: BLE001
                left = [PC, SRV]
                rep.check("remove the test devices", False, str(exc))
        if left:
            rep.check("the test devices are gone", False, f"still in the lab: {', '.join(left)}")
        else:
            rep.check("the test devices are gone", True)
        skip = {d.key for d in (r.pc, r.srv) if d is not None}
        try:
            after = lab.read_lab(tier="full")
            if not after.complete:
                raise RuntimeError("part of the lab couldn't be read: " + "; ".join(after.errors[:5]))
            fp0, names0 = _others(before_state, skip)
            fp1, names1 = _others(after, skip)
            diff = sorted({names0.get(k) or names1.get(k) for k in set(fp0) | set(fp1) if fp0.get(k) != fp1.get(k)})
            rep.check("every other device, cable and note is exactly as before", not diff,
                      "" if not diff else "different now: " + ", ".join(diff))
        except Exception as exc:                 # noqa: BLE001
            rep.check("every other device, cable and note is exactly as before", False, f"couldn't check: {exc}")
    if rep.failed:
        rep.line()
        rep.line("Something didn't work. To put the lab back exactly as it was before the selftest, run:")
        rep.line(f"  ciscopktrewind rewind \"{label}\"")
        return codes.FAILED
    return codes.OK
