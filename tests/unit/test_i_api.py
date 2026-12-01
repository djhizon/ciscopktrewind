"""Package I (0.3): the operation layer (api.py) with a scripted 0.3 lab instead of Packet Tracer.

Lab3 answers read_lab (IOS, hosts with facts, the canvas), runs Ops (ios_commands, set_facts,
remove_facts, link_delete, device_remove) with their guards, and saves/opens "files" as JSON.
The watcher (lab.Watcher via api.start) records the changes, so the timeline entries undo,
redo and rewind act on have the real shapes."""

from __future__ import annotations

import errno
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ciscopktrewind import api, codes
from ciscopktrewind import timeline as tl
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.ops import OpResult
from ciscopktrewind.store import SnapshotStore, device_key
from ciscopktrewind.transports import DeviceState, LabState, TopoDevice, TopoLink, Topology, TransportError
from ciscopktrewind.verify import config_guard

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
SHUT = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
SECRET = "0822455D0A16"                       # the type-7 password in R1: never in any output
ID1 = DeviceIdentity("2911", "S1", "R1")
IDPC = DeviceIdentity("PC-PT", "S3", "PC1")
PCFACTS = {"host.dns": "8.8.8.8", "host.gateway": "192.168.1.1", "port.FastEthernet0.dhcp": False,
           "port.FastEthernet0.ip": "192.168.1.50", "port.FastEthernet0.mask": "255.255.255.0"}
MODELS = {"R1": ("2911", "S1", 0), "PC1": ("PC-PT", "S3", 8), "SW9": ("2960-24TT", "S9", 1),
          "PC9": ("PC-PT", "S99", 8), "XA": ("2911", "XA1", 0), "XB": ("2911", "XB1", 0)}


def key(name):
    model, serial, _ = MODELS[name]
    return device_key(DeviceIdentity(model, serial, name))


def default_ios(name, cmds):
    flat = [c for _, c in cmds]
    if "no shutdown" in flat:
        return R1
    if "shutdown" in flat:
        return SHUT
    raise AssertionError(f"unexpected commands {flat}")


class Lab3:
    def __init__(self, folder: Path):
        self.ios = {"R1": R1}
        self.hosts = {"PC1": dict(PCFACTS)}
        self.extra = ["SW9"]                          # on the canvas, neither IOS-read nor host
        self.links = {(("PC1", "FastEthernet0"), ("R1", "GigabitEthernet0/0"))}
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)
        self.active = str(folder / "My Lab.pkt")
        self.activity = False
        self.ran: list = []
        self.before_read: list = []                   # callables run before each read
        self.fail_reads = 0
        self.lose_reply_then_fail = 0                 # apply the next Op, then no reply and N failed reads
        self.apply_ios = default_ios
        self.reads = 0
        self.saves = 0
        self.save_fails = False
        self.open_raises = False

    # -- reading --------------------------------------------------------------------
    def _topo(self) -> Topology:
        names = list(self.ios) + list(self.hosts) + list(self.extra)
        devs = []
        for i, n in enumerate(names):
            model, serial, typ = MODELS[n]
            devs.append(TopoDevice(key(n), n, model, serial, typ, 100.0 * i, 50.0, True))
        links = []
        for (a, b) in self.links:
            ends = sorted([(key(a[0]), a[1]), (key(b[0]), b[1])])
            links.append(TopoLink(ends[0][0], ends[0][1], ends[1][0], ends[1][1], "8100"))
        return Topology(tuple(sorted(devs, key=lambda d: d.key)),
                        tuple(sorted(links, key=lambda x: (x.a_key, x.a_port, x.b_key, x.b_port))))

    def read_lab(self, console=False, startup=(), tier="fast"):
        self.reads += 1
        if self.before_read:
            f = self.before_read.pop(0)
            if f:
                f(self)
        if self.fail_reads:
            self.fail_reads -= 1
            raise TransportError("Packet Tracer didn't answer")
        devices = tuple((n, DeviceState(DeviceIdentity(*MODELS[n][:2], n), t, None)) for n, t in sorted(self.ios.items()))
        hosts = tuple((n, DeviceState(DeviceIdentity(*MODELS[n][:2], n), "", None, facts=tuple(sorted(f.items()))))
                      for n, f in sorted(self.hosts.items()))
        others = tuple((n, MODELS[n][0], MODELS[n][1]) for n in list(self.hosts) + list(self.extra))
        return LabState(devices, others, (), hosts=hosts, topology=self._topo(), tier=tier)

    def modes(self):
        return {"activity": self.activity, "simulation": False, "realtime": True}

    # -- changing -------------------------------------------------------------------
    def run(self, op):
        self.ran.append(op)
        expect = dict(op.guard.expect)
        name = op.device_name
        if op.kind == "ios_commands":
            if config_guard(self.ios[name]) != expect.get("config"):
                return OpResult(op.op_id, "refused-stale")
            self.ios[name] = self.apply_ios(name, op.args["commands"])
            r = OpResult(op.op_id, "applied", readback=(("config", config_guard(self.ios[name])),))
        elif op.kind in ("set_facts", "remove_facts"):
            facts = self.hosts[name]
            if any(facts.get(k) != v for k, v in expect.items()):
                return OpResult(op.op_id, "refused-stale")
            if op.kind == "set_facts":
                facts.update({k: v for k, v in op.args["facts"]})
            else:
                for k in op.args["keys"]:
                    facts.pop(k, None)
            r = OpResult(op.op_id, "applied")
        elif op.kind == "link_delete":
            self.links = {lk for lk in self.links if (name, op.args["a_port"]) not in lk}
            r = OpResult(op.op_id, "applied")
        elif op.kind == "device_remove":
            self.extra = [x for x in self.extra if x != name]
            self.hosts.pop(name, None)
            self.links = {lk for lk in self.links if name not in (lk[0][0], lk[1][0])}
            r = OpResult(op.op_id, "applied")
        else:
            raise AssertionError(op.kind)
        if self.lose_reply_then_fail:
            self.fail_reads = self.lose_reply_then_fail
            self.lose_reply_then_fail = 0
            raise TransportError("no reply")
        return r

    # -- files ------------------------------------------------------------------------
    def save_to_bytes(self):
        if self.save_fails:
            raise TransportError("save point came back incomplete")
        self.saves += 1
        return json.dumps({"ios": self.ios, "hosts": self.hosts, "extra": self.extra,
                           "links": sorted([list(map(list, lk)) for lk in self.links])}).encode()

    def open_file(self, path):
        d = json.loads(Path(path).read_bytes())
        self.ios, self.hosts, self.extra = d["ios"], d["hosts"], d["extra"]
        self.links = {tuple(tuple(x) for x in lk) for lk in d["links"]}
        self.active = path
        if self.open_raises:
            raise TransportError("no reply")
        return path

    def active_file(self):
        return self.active


def factory(lab):
    return lambda: (lab, lambda: None)


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "state"))
    return SnapshotStore(tmp_path / "state")


@pytest.fixture
def lab(tmp_path):
    return Lab3(tmp_path / "labs")


def watch(store, lab, *scripts, polls=None):
    """Run `start` over the scripted reads (script[i] runs before read i); return its lines."""
    lines: list[str] = []
    lab.before_read = list(scripts)
    r = api.start(max_polls=polls or max(len(scripts), 1), lab_factory=factory(lab), store=store,
                  sleep=lambda s: None, out=lines.append)
    assert r.code == codes.OK, lines
    return lines


def entries(store, kind=None):
    lab_id = store.current_lab()["lab_id"]
    t = store.timeline(lab_id)
    return [e for e in t if kind is None or e.get("kind") == kind]


def rewrite_timeline(store, fn):
    lab_id = store.current_lab()["lab_id"]
    t = [fn(dict(e)) for e in store.timeline(lab_id)]
    path = store.lab_dir(lab_id) / "timeline.jsonl"
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in t), encoding="utf-8")


def shut(lab):
    lab.ios["R1"] = SHUT


def assert_clean(r: api.Result):
    blob = json.dumps(r.data) + "\n".join(r.lines)
    assert SECRET not in blob
    json.dumps(r.data)                                # JSON-able


# --- undo: IOS --------------------------------------------------------------------------------


def test_ios_undo_checked_writes_intent_and_end_entry(store, lab):
    watch(store, lab, None, shut)
    out: list[str] = []
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab), out=out.append)
    assert r.code == codes.OK, r.lines
    assert lab.ios["R1"] == R1
    assert "Undo one change: only R1 is touched." in r.lines[0]
    assert r.lines[-1].startswith("R1 is back to how it was just before") and r.lines[-1].endswith("(checked).")
    assert out == list(r.lines)                       # streamed as produced
    intent = entries(store, "intent")[-1]
    end = entries(store, "undo")[-1]
    assert intent["op_id"] == end["op_id"] and intent["action"] == "undo"
    assert intent["plan_hash"] == r.data["plan_id"] and intent["keys"] == [key("R1")]
    assert end["result"] == "checked" and end["keys"] == [key("R1")] and end["to"] == intent["to"]
    assert r.data["save_point"] and any(e.get("reason") == "before undo" for e in entries(store, "savepoint"))
    assert not tl.open_intents(entries(store))
    assert set(r.data) >= {"action", "lab_id", "change", "device", "scope", "also", "steps", "plan_id",
                           "outcome", "result", "op_id", "save_point", "when"}
    assert_clean(r)


def test_redo_brings_the_change_back(store, lab):
    watch(store, lab, None, shut)
    assert api.undo(confirm=True, store=store, lab_factory=factory(lab)).code == codes.OK
    r = api.redo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK, r.lines
    assert lab.ios["R1"] == SHUT and r.lines[-1].endswith("again (checked).")
    end = entries(store, "redo")[-1]
    assert end["result"] == "checked" and isinstance(end["redoes"], int) and end["op_id"]
    assert api.redo(confirm=True, store=store, lab_factory=factory(lab)).code == codes.NOTHING


def test_needs_confirm_returns_plan_id_and_plan_id_applies_exactly_it(store, lab):
    watch(store, lab, None, shut)
    r = api.undo(store=store, lab_factory=factory(lab))
    assert r.code == codes.NEEDS_CONFIRM and len(r.data["plan_id"]) == 16
    assert lab.ran == [] and f"--plan {r.data['plan_id']}" in r.lines[-1]
    r2 = api.undo(plan_id=r.data["plan_id"], store=store, lab_factory=factory(lab))
    assert r2.code == codes.OK and lab.ios["R1"] == R1


def test_a_plan_id_for_another_state_is_refused_and_nothing_is_typed(store, lab):
    watch(store, lab, None, shut)
    r = api.undo(store=store, lab_factory=factory(lab))
    lab.ios["R1"] = SHUT.replace("hostname R1", "hostname R1\nip domain-lookup", 1)   # changed after the preview
    r2 = api.undo(plan_id=r.data["plan_id"], store=store, lab_factory=factory(lab))
    assert r2.code == codes.REFUSED and lab.ran == []
    assert "changed since you confirmed" in "\n".join(r2.lines)
    end = entries(store, "undo")[-1]
    assert end["result"] != "checked"                 # a refused undo never closes the change (defect 6)
    assert tl.undoable(entries(store))


def test_ask_callback_yes_and_no(store, lab):
    watch(store, lab, None, shut)
    asked = []
    r = api.undo(ask=lambda q: asked.append(q) or False, store=store, lab_factory=factory(lab))
    assert r.code == codes.NEEDS_CONFIRM and r.lines[-1] == "Cancelled: nothing was changed." and lab.ran == []
    assert asked == ["Type 'yes' to continue: "]
    r = api.undo(ask=lambda q: True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK


def test_busy_when_another_operation_holds_the_lock(store, lab):
    watch(store, lab, None, shut)
    with store.lock(store.current_lab()["lab_id"], "op"):
        r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.BUSY and lab.ran == []
    assert "another ciscopktrewind is changing this lab" in r.lines[-1].lower()


def test_unknown_outcome_is_reconciled_by_the_next_command(store, lab):
    watch(store, lab, None, shut)
    lab.lose_reply_then_fail = 1                      # it ran, but the reply and the read-back are lost
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.FAILED and r.data["result"] == "unknown"
    assert "checked by the next ciscopktrewind command" in "\n".join(r.lines)
    assert tl.open_intents(entries(store))
    r2 = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert any("did finish; it's recorded now (checked)." in ln for ln in r2.lines)
    assert not tl.open_intents(entries(store))
    assert r2.code == codes.NOTHING                   # the change is undone now: nothing left


def test_an_intent_that_never_happened_is_abandoned(store, lab):
    watch(store, lab, None, shut)
    lab_id = store.current_lab()["lab_id"]
    t = entries(store)
    change = next(n for n, e in enumerate(t, 1) if e.get("kind") == "change")
    api._intent(store, lab_id, "undo", device="R1", key=key("R1"), targets=[change], plan_hash="x" * 16,
                keys=[key("R1")], to=t[change - 1]["from"], scope="ios")
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert any("didn't finish, so it isn't counted" in ln for ln in r.lines)
    assert entries(store, "abandoned") and r.code == codes.OK   # then the real undo ran


def test_nothing_recorded_and_typos(store, lab):
    r = api.undo(store=store, lab_factory=factory(lab))
    assert r.code == codes.NOTHING and r.lines[-1].startswith("Nothing recorded for this lab. Run start first")
    watch(store, lab, None, shut)
    r = api.undo("R11", store=store, lab_factory=factory(lab))
    assert r.code == codes.NOTHING
    assert r.lines[-1] == "No device named R11. Did you mean R1? Try: ciscopktrewind undo R1"
    r = api.undo("r1", confirm=True, store=store, lab_factory=factory(lab))       # case-insensitive
    assert r.code == codes.OK


def test_an_old_change_needs_more_than_yes(store, lab):
    watch(store, lab, None, shut)
    two_days = (datetime.now(timezone.utc) - timedelta(days=2, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rewrite_timeline(store, lambda e: {**e, "at": two_days} if e.get("kind") == "change" else e)
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.NEEDS_CONFIRM and lab.ran == []
    text = "\n".join(r.lines)
    assert "is from two days ago" in text and "--yes alone isn't enough" in text
    asked = []
    api.undo(ask=lambda q: asked.append(q) or False, store=store, lab_factory=factory(lab))
    assert asked == ["Undo it anyway? Type 'yes' to continue: "]
    n = r.data["change"]
    assert api.undo(str(n), confirm=True, store=store, lab_factory=factory(lab)).code == codes.OK


def test_device_gone_is_rewind_only(store, lab):
    watch(store, lab, None, shut)
    del lab.ios["R1"]
    lab.extra.append("XA")
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.REFUSED and "can only come back with rewind" in r.lines[-1]


# --- agents vs students ------------------------------------------------------------------------


def test_agent_never_undoes_a_typed_change_without_its_number(store, lab):
    watch(store, lab, None, shut)
    rewrite_timeline(store, lambda e: {**e, "via": "cli", "typed": ["shutdown"]} if e.get("kind") == "change" else e)
    r = api.undo(confirm=True, agent=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.REFUSED and lab.ran == [] and "only by its number" in r.lines[-1]
    n = next(n for n, e in enumerate(entries(store), 1) if e.get("kind") == "change")
    assert api.undo(str(n), confirm=True, agent=True, store=store, lab_factory=factory(lab)).code == codes.OK


def test_agent_pick_skips_typed_changes_and_refuses_when_one_would_go_too():
    t = [{"kind": "baseline", "device": "R1", "key": "k1", "to": "a"},
         {"kind": "change", "device": "R1", "key": "k1", "from": "a", "to": "b", "via": "outside"},
         {"kind": "change", "device": "R2", "key": "k2", "from": "c", "to": "d", "via": "cli"}]
    choice, why = api._agent_pick(t, None)
    assert choice.number == 2 and why is None
    t.append({"kind": "change", "device": "R1", "key": "k1", "from": "b", "to": "e", "via": "cli"})
    choice, why = api._agent_pick(t, None)
    assert choice is None and "would also take back change 4" in why


# --- undo: PC settings and the canvas ----------------------------------------------------------


def test_facts_undo_checked_and_stale_refused(store, lab):
    watch(store, lab, None, lambda l: l.hosts["PC1"].update({"port.FastEthernet0.ip": "10.9.9.9"}))
    change = entries(store, "change")[-1]
    assert change["scope"] == "facts" and change["device"] == "PC1"
    lab.hosts["PC1"]["port.FastEthernet0.ip"] = "10.1.1.1"            # changed again, not yet recorded
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.REFUSED and lab.ran == [] and "changed again" in "\n".join(r.lines)
    lab.hosts["PC1"]["port.FastEthernet0.ip"] = "10.9.9.9"
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK, r.lines
    assert lab.hosts["PC1"]["port.FastEthernet0.ip"] == "192.168.1.50"
    assert r.lines[-1].startswith("PC1's settings are back to how they were just before")
    assert any("IP address" in s for s in r.data["steps"])
    end = entries(store, "undo")[-1]
    assert end["scope"] == "facts" and end["result"] == "checked"


def test_canvas_cable_undo(store, lab):
    watch(store, lab, None, lambda l: l.links.add((("R1", "GigabitEthernet0/1"), ("SW9", "FastEthernet0/1"))))
    assert entries(store, "change")[-1]["scope"] == "topology"
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK, r.lines
    assert (("R1", "GigabitEthernet0/1"), ("SW9", "FastEthernet0/1")) not in lab.links
    assert r.lines[-1].startswith("The canvas is back to how it was just before")


def test_removing_an_added_device_needs_its_own_confirmation_listing_cables(store, lab):
    def add(l):
        l.extra.append("PC9")
        l.links.add((("PC9", "FastEthernet0"), ("SW9", "FastEthernet0/2")))
    watch(store, lab, None, add)
    t = entries(store)
    n = next(n for n, e in enumerate(t, 1) if (e.get("op") or {}).get("kind") == "device-added")
    r = api.undo(str(n), confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.NEEDS_CONFIRM and lab.ran == []
    text = "\n".join(r.lines)
    assert "This removes PC9 from the lab." in text and "with its cable: " in text
    assert "Removing a device needs its own confirmation." in text
    r2 = api.undo(str(n), plan_id=r.data["plan_id"], store=store, lab_factory=factory(lab))
    assert r2.code == codes.OK, r2.lines
    assert "PC9" not in lab.extra
    assert entries(store, "intent")[-1]["action"] == "remove-device"


# --- save and rewind ---------------------------------------------------------------------------


def test_save_with_a_name_and_bad_names(store, lab):
    watch(store, lab, None)
    r = api.save("before vlans", store=store, lab_factory=factory(lab))
    assert r.code == codes.OK and r.data["handle"] == "before vlans" and r.data["label"] == "before vlans"
    assert r.lines[-1].endswith('ciscopktrewind rewind "before vlans"')
    assert api.save("Before VLANs", store=store, lab_factory=factory(lab)).code == codes.USAGE
    assert api.save("x" * 65, store=store, lab_factory=factory(lab)).code == codes.USAGE
    assert api.save("18:14", store=store, lab_factory=factory(lab)).code == codes.USAGE
    assert api.save("7", store=store, lab_factory=factory(lab)).code == codes.USAGE
    sp = [e for e in entries(store, "savepoint") if e.get("label")][-1]
    assert sp["devices"] and sp["facts_ids"] and sp["topo_id"]   # manifest ids on the timeline (F)


def test_rewind_by_name_restores_checks_everything_and_records(store, lab):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    watch(store, lab, shut, lambda l: l.hosts["PC1"].update({"host.gateway": "10.0.0.1"}))
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK, r.lines
    assert lab.ios["R1"] == R1 and lab.hosts["PC1"]["host.gateway"] == "192.168.1.1"
    assert r.data["result"] == "checked" and r.data["checks"] >= 4   # IOS + PC1 + canvas + device list
    assert "These 2 later change(s) will also go" in "\n".join(r.lines)
    end = entries(store, "rewind")[-1]
    intent = entries(store, "intent")[-1]
    assert end["op_id"] == intent["op_id"] and end["result"] == "checked" and intent["copy"]
    assert not tl.undoable(entries(store))
    assert Path(r.data["copy"]).parent == Path(lab.folder)          # next to the lab file
    assert_clean(r)


def test_rewind_verification_is_never_vacuous(store, lab):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    real_open = lab.open_file

    def broken_open(path):
        real_open(path)
        lab.hosts["PC1"]["host.dns"] = "1.1.1.1"                     # the reopened lab differs
        return path
    lab.open_file = broken_open
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.FAILED and r.data["result"] == "mismatch" and "PC1 settings" in r.data["mismatched"]
    assert entries(store, "rewind")[-1]["result"] == "mismatch"


def test_rewind_lists_with_handles_and_refuses_ambiguity(store, lab, monkeypatch):
    watch(store, lab, None)
    pts = store.checkpoints(store.current_lab()["lab_id"])
    r = api.rewind(store=store, lab_factory=factory(lab))
    assert r.code == codes.OK and r.lines[0] == "Save points (newest first):"
    assert all(p["handle"] for p in r.data["save_points"])
    # Two points in the same minute: "HH:MM" is ambiguous, both are listed, nothing changes.
    api.save(store=store, lab_factory=factory(lab))
    pts = store.checkpoints(store.current_lab()["lab_id"])
    same_minute = [pts[0], dict(pts[-1], at=pts[0]["at"][:17] + "59Z")]
    monkeypatch.setattr(SnapshotStore, "checkpoints", lambda self, lab_id: same_minute)
    saves = lab.saves
    hm = api._local_hms(pts[0])[:5]
    r = api.rewind(hm, confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.USAGE and r.lines[0] == f"2 save points match {hm}, so nothing was changed. Pick one:"
    assert len(r.data["matches"]) == 2 and lab.saves == saves
    # Number vs hour: make the newest point's hour 5, a number that names a different point. Its
    # time is pinned to 05:30 local (not "now"), so this holds at any time of day (at hour 0 or 1
    # the number and the time would name the same point, or none).
    at_five = datetime.now().astimezone().replace(hour=5, minute=30, second=0, microsecond=0)
    pinned = at_five.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pts[-1] = dict(pts[-1], at=pinned)
    hour = api._local_hour(pts[-1])
    assert hour == 5
    many = [dict(pts[0], name=f"20261201T0000{i:02d}Z") for i in range(hour + 1)]
    pts2 = many + [pts[-1]]
    by_number, by_time = api._match_points(pts2, str(hour))
    assert by_number and by_time
    monkeypatch.setattr(SnapshotStore, "checkpoints", lambda self, lab_id: pts2)
    r = api.rewind(str(hour), confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.USAGE and "could mean two things" in r.lines[0]
    assert any(f"save point {hour}:" in ln for ln in r.lines) and any("the save point at" in ln for ln in r.lines)


def test_handle_is_unique_and_parses_back():
    def p(name, at, label=None):
        return {"name": name, "at": at, "reason": "after changes", "label": label}
    pts = [p("20261201T101400Z", "2026-12-01T10:14:00Z"), p("20261201T101410Z", "2026-12-01T10:14:10Z"),
           p("20261130T101400Z", "2026-11-30T10:14:00Z"), p("20261201T120000Z", "2026-12-01T12:00:00Z", "good")]
    pts.sort(key=lambda x: x["at"])
    for q in pts:
        h = api.handle(pts, q)
        num, tm = api._match_points(pts, h)
        assert (num + tm) == [q], (h, q)
    assert api.handle(pts, pts[-1]) == "good"


def test_rewind_not_found_and_nothing_yet(store, lab):
    r = api.rewind(store=store, lab_factory=factory(lab))
    assert r.code == codes.NOTHING and r.lines[0].startswith("No save points yet.")
    watch(store, lab, None)
    r = api.rewind("03:33:33", store=store, lab_factory=factory(lab))
    assert r.code == codes.NOTHING and "No save point at 03:33:33" in r.lines[-1]


def test_rewind_refuses_an_activity_and_another_labs_point(store, lab):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    lab.activity = True
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.REFUSED and ".pka" in r.lines[0] and r.data["reason"] == "activity"
    lab.activity = False
    lab.active = str(lab.folder / "Other Lab.pkt")
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.REFUSED and r.data["reason"] == "another_lab" and "My Lab.pkt" in r.lines[0]
    lab.active = str(lab.folder / "My Lab (rewound to 10-14).pkt")         # our own copy: same lab
    assert api._wrong_lab(store.checkpoints(store.current_lab()["lab_id"])[-1],
                          lab.read_lab(), lab.active) is None


def test_rewind_copy_falls_back_to_a_private_folder(store, lab, tmp_path, monkeypatch):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    locked = tmp_path / "onedrive"
    locked.mkdir()
    lab.active = str(locked / "My Lab.pkt")
    if os.name == "nt":
        # chmod can't make a folder unwritable on Windows; Controlled Folder Access / OneDrive
        # refuse the create with a PermissionError, so do that
        real_open = os.open

        def refuse(path, *a, **kw):
            if Path(path).parent == locked:
                raise PermissionError(errno.EACCES, "Access is denied", str(path))
            return real_open(path, *a, **kw)
        monkeypatch.setattr(os, "open", refuse)
    else:
        locked.chmod(0o500)
    try:
        r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    finally:
        if os.name != "nt":
            locked.chmod(0o700)
    assert r.code == codes.OK, r.lines
    assert any(ln.startswith("Couldn't write next to your lab") and "so the copy is in" in ln for ln in r.lines)
    assert Path(r.data["copy"]).parent == store.lab_dir(store.current_lab()["lab_id"]) / "rewound"


@pytest.mark.skipif(sys.platform != "win32", reason="the 250-character path check is Windows-only")
def test_rewind_copy_with_a_too_long_path_falls_back_on_windows(store, lab, tmp_path):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    deep = tmp_path / ("d" * 120) / ("e" * 120)                  # the copy's full path is over 250 characters
    lab.active = str(deep / "My Lab.pkt")
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK, r.lines
    assert any(ln.startswith("Couldn't write next to your lab") for ln in r.lines)
    assert Path(r.data["copy"]).parent == store.lab_dir(store.current_lab()["lab_id"]) / "rewound"


def test_rewind_that_lost_its_reply_is_reconciled(store, lab):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    lab.open_raises = True
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.FAILED and r.data["result"] == "unknown"
    assert tl.open_intents(entries(store))
    lab.open_raises = False
    r = api.rewind(store=store, lab_factory=factory(lab))
    assert not any("did finish" in ln for ln in r.lines)          # listing doesn't take the lock
    r = api.undo(store=store, lab_factory=factory(lab))
    assert any("An earlier rewind" in ln and "did finish" in ln for ln in r.lines)
    assert entries(store, "rewind")[-1]["result"] == "checked"


def test_rewind_needs_confirm_and_is_bound_to_the_plan(store, lab):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    r = api.rewind("good", store=store, lab_factory=factory(lab))
    assert r.code == codes.NEEDS_CONFIRM and r.data["plan_id"]
    watch(store, lab, shut)                                         # a change after the preview
    r2 = api.rewind("good", plan_id=r.data["plan_id"], store=store, lab_factory=factory(lab))
    assert r2.code == codes.REFUSED and r2.data["reason"] == "lab_changed" and lab.ios["R1"] == SHUT


# --- start --------------------------------------------------------------------------------------


def test_start_twice_says_already_watching(store, lab):
    watch(store, lab, None)
    lab_id = store.current_lab()["lab_id"]
    with store.lock(lab_id, "watch"):
        r = api.start(max_polls=1, store=store, lab_factory=factory(lab), sleep=lambda s: None)
    assert r.code == codes.OK and r.data["already"]
    assert r.lines[0].startswith("Already watching this lab (since ") and "ciscopktrewind stop" in r.lines[0]


def test_failed_save_points_and_reads_never_stop_watching(store, lab):
    lab.save_fails = True
    lab.fail_reads = 0
    lines = watch(store, lab, None, None, lambda l: setattr(l, "fail_reads", 2), None, None, shut, polls=6)
    text = "\n".join(lines)
    assert text.count("Couldn't take a save point") == 1
    assert "Leave this window open" in text and "Save point taken." not in text
    assert text.count("Can't read the lab right now") == 1 and "Reading the lab again." in text
    assert "R1: interface GigabitEthernet0/1: shutdown" in text


def test_start_switches_to_another_lab(store, lab):
    def other(l):
        l.ios = {"XA": R1, "XB": R1}
        l.hosts, l.extra, l.links = {}, [], set()
    lines = watch(store, lab, None, other, None, polls=3)
    assert any("A different lab is open now" in ln for ln in lines)
    cur = store.current_lab()
    assert store.lock_holder(cur["lab_id"], "watch") is None          # released at the end
    first = entries(store)                                            # the pointer names the new lab
    assert {e.get("device") for e in first if e.get("kind") == "baseline"} >= {"XA", "XB"}
    assert not any(e.get("device") == "R1" for e in first)


def test_start_sets_the_pointer_and_heartbeat(store, lab):
    watch(store, lab, None)
    cur = store.current_lab()
    assert cur["pid"] is not None and cur["active_file"] == lab.active


# --- history and log without Packet Tracer -------------------------------------------------------


def no_pt():
    raise AssertionError("history must not need Packet Tracer")


def test_history_and_log_work_without_packet_tracer(store, lab):
    watch(store, lab, None, shut)
    r = api.history(store=store, lab_factory=no_pt)
    assert r.code == codes.OK and any("R1: interface GigabitEthernet0/1: shutdown" in ln for ln in r.lines)
    assert r.data["entries"][0]["n"] is not None or r.data["entries"][0]["kind"] == "savepoint"
    assert any(ln.startswith("Not watching since ") for ln in r.lines)
    assert {"n", "at", "when", "kind", "device", "text", "hint"} <= set(r.data["entries"][0])
    r = api.log(store=store, lab_factory=no_pt)
    assert r.code in (codes.OK, codes.NOTHING)
    r = api.history("R11", store=store, lab_factory=no_pt)
    assert r.code == codes.NOTHING and r.lines[0].startswith("No device named R11. Did you mean R1?")


def test_history_marks_undone_and_redo_and_savepoint_handles(store, lab):
    watch(store, lab, None, shut)
    api.undo(confirm=True, store=store, lab_factory=factory(lab))
    r = api.history(store=store, lab_factory=no_pt)
    text = "\n".join(r.lines)
    assert "[undone]" in text and "[redo]" in text and "[rewind " in text


def test_history_shows_a_damaged_line_as_one_plain_row(store, lab):
    watch(store, lab, None, shut)
    lab_id = store.current_lab()["lab_id"]
    tl_path = store.lab_dir(lab_id) / "timeline.jsonl"
    good_lines = tl_path.read_bytes().split(b"\n")
    tl_path.write_bytes(b"\n".join([good_lines[0], b"not json{", *good_lines[1:]]))
    t = store.timeline(lab_id)
    n = next(i for i, e in enumerate(t, 1) if e.get("kind") == "damaged")
    r = api.history(store=store, lab_factory=no_pt)
    rows = [ln for ln in r.lines if f"{n:>4}  (damaged history line, skipped)" == ln]
    assert len(rows) == 1
    assert not any("None" in ln for ln in r.lines)
    assert r.data["damaged"] == 1 and any("1 damaged" in ln for ln in r.lines)
    assert any(e["n"] == n and e["device"] is None for e in r.data["entries"])
    r = api.history("R1", store=store, lab_factory=no_pt)
    assert not any("None" in ln for ln in r.lines)


def test_history_reports_an_open_intent(store, lab):
    watch(store, lab, None, shut)
    lab_id = store.current_lab()["lab_id"]
    api._intent(store, lab_id, "undo", device="R1", key=key("R1"), targets=[2], plan_hash="0" * 16, keys=[])
    r = api.history(store=store, lab_factory=no_pt)
    assert any("never reported back" in ln for ln in r.lines) and r.data["open_intents"] == 1


# --- forget ---------------------------------------------------------------------------------------


def test_forget(store, lab):
    watch(store, lab, None, shut)
    r = api.forget(store=store, lab_factory=no_pt)
    assert r.code == codes.NEEDS_CONFIRM and "forget --yes" in r.lines[-1]
    r = api.forget(confirm=True, store=store, lab_factory=no_pt)
    assert r.code == codes.OK and r.data["deleted"]
    assert api.history(store=store, lab_factory=no_pt).code == codes.NOTHING


# --- status ---------------------------------------------------------------------------------------


def test_status_survives_a_pt_error_reply(store, monkeypatch):
    from ciscopktrewind.transports import pt_bridge

    class Sender:
        def __call__(self, js, timeout):
            return "PT_ERROR: ReferenceError: ipc is not defined"

        def close(self):
            pass
    monkeypatch.setattr(pt_bridge, "connect", lambda *a, **k: Sender())
    r = api.status(store=store)
    assert r.code == codes.OK and not r.data["connected"]
    assert "Connected: no (Packet Tracer answered with an error)." in r.lines
    assert {"version", "python", "connected", "devices", "store", "watching"} <= set(r.data)


def test_status_shows_watcher(store, lab):
    watch(store, lab, None)
    lab_id = store.current_lab()["lab_id"]
    with store.lock(lab_id, "watch"):
        r = api.status(store=store, names=lambda: ["R1"])
    assert r.data["watching"] and any(ln.startswith("Watching: yes") for ln in r.lines)
    r = api.status(store=store, names=lambda: ["R1"])
    assert not r.data["watching"] and any(ln.startswith("Not watching since") for ln in r.lines)


def test_unreachable_is_a_result():
    def down():
        raise TransportError("Packet Tracer isn't connected")
    r = api.undo(lab_factory=down, store=SnapshotStore.__new__(SnapshotStore))
    assert r.code == codes.UNREACHABLE and r.data["error"] == "Packet Tracer isn't connected"
    assert r.lines[-1] == "Can't reach Packet Tracer: Packet Tracer isn't connected"
