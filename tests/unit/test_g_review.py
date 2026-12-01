"""Package G review fixes (2026-12-01), against the REAL facts.py and topology.py."""

from dataclasses import replace

import pytest

from ciscopktrewind import topology as topomod
from ciscopktrewind.apply import also_takes_back, apply_topology, redo, restore_facts, restore_ios
from ciscopktrewind.facts import FactChange
from ciscopktrewind.model import DeviceIdentity, VlanEntry
from ciscopktrewind.store import SnapshotStore, StoreError, device_key, new_snapshot
from ciscopktrewind.timeline import choose_undo
from ciscopktrewind.transports import DeviceState, TopoLink, Topology
from ciscopktrewind.verify import fnv1a32, vlan_text

from test_g_support import BROKEN, BROKEN2, ID, PC_ID, R1, FakeLab, ios_lab, topo_device


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def good(text=R1, vlans=()):
    return new_snapshot(text, vlans, ID, source="test", taken_at="2026-12-01T00:00:00Z")


# 1 -- a re-read between chunks must match the remaining plan exactly ----------------------

def test_student_change_between_chunks_without_readback_hash_stops(store):
    lab = ios_lab(config=BROKEN2, readback_config=False)
    line = "service timestamps log datetime msec\n"
    assert line in BROKEN2

    def student(lab_, op):
        st = lab_.devices["R1"]
        lab_.devices["R1"] = replace(st, config_text=st.config_text.replace(line, "", 1))
    lab.after_run = student
    r = restore_ios(lab, good(), store, chunk=1)
    assert len(lab.ran) == 1                                  # the second chunk was never sent
    assert r.outcome == "partial" and "changed between steps" in r.detail
    assert line not in lab.devices["R1"].config_text          # the student's work is kept
    assert "hostname R9" in lab.devices["R1"].config_text


# 2 -- target-facts mode never treats an unread section as "nothing to do" ----------------

PCF = {"port.FastEthernet0.ip": "10.9.9.9", "port.FastEthernet0.mask": "255.0.0.0",
       "port.FastEthernet0.dhcp": False, "svc.dns.enabled": True}


def pc_lab(values, unread=()):
    return FakeLab(hosts={"PC1": DeviceState(PC_ID, "", None, facts=tuple(sorted(values.items())),
                                             unread=unread)})


def test_target_mode_unread_scope_fails_and_sends_nothing(store):
    lab = pc_lab(PCF, unread=("svc.",))
    r = restore_facts(lab, "PC1", (("svc.dns.enabled", False),), store, keys=("svc.dns",))
    assert r.outcome == "failed" and lab.ran == [] and "couldn't read" in r.detail
    r = restore_facts(lab, "PC1", (("port.FastEthernet0.ip", "192.168.1.5"),), store)   # whole device
    assert r.outcome == "failed" and lab.ran == []


def test_target_mode_unread_outside_scope_is_fine(store):
    lab = pc_lab(PCF, unread=("svc.",))
    r = restore_facts(lab, "PC1", (("port.FastEthernet0.ip", "192.168.1.5"),), store,
                      keys=("port.FastEthernet0.ip",))
    assert r.outcome == "checked" and dict(lab.hosts["PC1"].facts)["port.FastEthernet0.ip"] == "192.168.1.5"


def test_redo_facts_with_the_real_engine(store):
    to = new_snapshot("", (), PC_ID, source="watch", facts=tuple(sorted({**PCF, "port.FastEthernet0.ip":
                                                                         "10.1.1.1"}.items())))
    store.save(to)
    lab = pc_lab(PCF)
    entry = {"scope": "facts", "device": "PC1", "key": device_key(PC_ID), "to": to.id,
             "keys": ["port.FastEthernet0.ip"]}
    preview = redo(lab, entry, store, dry_run=True)
    assert preview.outcome == "planned"
    r = redo(lab, entry, store, expected_plan_hash=preview.plan_hash)
    assert r.outcome == "checked" and dict(lab.hosts["PC1"].facts)["port.FastEthernet0.ip"] == "10.1.1.1"
    assert r.safety_snapshot_id


def test_as_changes_with_the_real_engine(store):
    lab = pc_lab(PCF)
    r = restore_facts(lab, "PC1", (FactChange("port.FastEthernet0.ip", "192.168.1.5", "10.9.9.9"),), store)
    assert r.outcome == "checked" and dict(lab.hosts["PC1"].facts)["port.FastEthernet0.ip"] == "192.168.1.5"


# 3 -- a failing after-restore save keeps the result and op ids ---------------------------

def test_after_restore_store_error_keeps_the_result(store, monkeypatch):
    calls = []
    real = store.save

    def save(snap):
        calls.append(snap)
        if len(calls) > 1:
            raise StoreError("disk full")
        return real(snap)
    monkeypatch.setattr(store, "save", save)
    r = restore_ios(ios_lab(), good(), store)
    assert r.outcome == "verified" and r.op_ids and "couldn't be saved" in r.detail


# 4 -- "also takes back" from timeline.choose_undo ------------------------------------------

def test_also_lines_from_choose_undo():
    tl = [{"at": "2026-12-01T10:00:00Z", "kind": "change", "scope": "ios", "device": "R1", "key": "k1",
           "from": "a" * 64, "to": "b" * 64, "summary": "R1: hostname changed", "via": "cli"},
          {"at": "2026-12-01T10:01:00Z", "kind": "change", "scope": "ios", "device": "R1", "key": "k1",
           "from": "b" * 64, "to": "c" * 64, "summary": "R1: interface shut", "via": "cli"}]
    choice = choose_undo(tl, "1")
    assert choice.also_reverts == (2,)
    assert also_takes_back(choice.also_reverts, tl) == ("This also takes back #2: R1: interface shut",)
    assert also_takes_back((5,)) == ("This also takes back change #5",)


# 5, 8 -- topology with the REAL inverse_ops, read fresh, canvas guards enforced ------------

A, B = "a" * 32, "b" * 32


def canvas(links=(), name="PC1"):
    return Topology((topo_device(A, name, serial="SA"), topo_device(B, "SW1", serial="SB")), tuple(links))


CABLE = TopoLink(A, "FastEthernet0", B, "FastEthernet0/1", "8100")


def test_unplugged_cable_back_with_real_inverse_ops():
    (change,) = topomod.diff(canvas((CABLE,)), canvas())
    assert change.kind == "link-removed"
    lab = FakeLab(topology=canvas())
    r = apply_topology(lab, change)
    assert r.outcome == "checked" and lab.topology.links == (CABLE,)
    keys = [k for k, _ in lab.ran[0].guard.expect]
    assert "link:FastEthernet0" in keys and "peer_link:SW1:FastEthernet0/1" in keys


def test_port_taken_between_read_and_run_is_refused_stale_by_the_guard():
    (change,) = topomod.diff(canvas((CABLE,)), canvas())
    lab = FakeLab(topology=canvas())
    lab.before_run = lambda lab_, op: setattr(lab_, "topology", canvas(
        (TopoLink(A, "FastEthernet0", B, "FastEthernet0/2", "8100"),)))
    r = apply_topology(lab, change)
    assert r.outcome == "refused-stale" and len(lab.ran) == 1


def test_already_matching_canvas_is_nothing_to_do_not_refused():
    (change,) = topomod.diff(canvas((CABLE,)), canvas())
    lab = FakeLab(topology=canvas((CABLE,)))                 # plugged back by hand
    r = apply_topology(lab, change)
    assert r.outcome == "nothing-to-do" and lab.ran == []


def test_rename_back_with_real_inverse_ops_and_name_guard():
    (change,) = topomod.diff(canvas(), canvas(name="Lab-PC"))
    lab = FakeLab(topology=canvas(name="Lab-PC"))
    r = apply_topology(lab, change)
    assert r.outcome == "checked" and any(d.name == "PC1" for d in lab.topology.devices)


def test_topology_is_read_fresh_not_trusted():
    lab = FakeLab(topology=None)
    r = apply_topology(lab, topomod.TopoChange("device-power", A, {"power": True}, {"power": False}))
    assert r.outcome == "failed" and lab.ran == []


# 6 -- all Ops applied but nothing changed -> "failed" (the setter silently did nothing) -----

def test_facts_applied_but_unchanged_is_failed(store):
    lab = pc_lab(PCF)
    lab.script = ["noop"]
    r = restore_facts(lab, "PC1", (FactChange("port.FastEthernet0.ip", "192.168.1.5", "10.9.9.9"),), store)
    assert r.outcome == "failed" and len(lab.ran) == 1


def test_topology_applied_but_unchanged_is_failed():
    (change,) = topomod.diff(canvas(), canvas(name="Lab-PC"))
    lab = FakeLab(topology=canvas(name="Lab-PC"), script=["noop"])
    assert apply_topology(lab, change).outcome == "failed"


# 7 -- VLAN steps are guarded by the VLAN table ---------------------------------------------

DEFAULT = (VlanEntry(1, "default"),)
WANT = (VlanEntry(1, "default"), VlanEntry(10, "STAFF"))


def switch_lab(**kw):
    return FakeLab(devices={"R1": DeviceState(ID, R1, DEFAULT)}, **kw)


def test_vlan_chunk_carries_the_vlan_guard(store):
    lab = switch_lab()
    r = restore_ios(lab, good(vlans=WANT), store)
    assert r.outcome == "verified"
    assert dict(lab.ran[0].guard.expect)["vlans"] == fnv1a32(vlan_text(DEFAULT))


def test_vlan_table_changed_before_the_op_is_refused_stale(store):
    lab = switch_lab()

    def student(lab_, op):
        st = lab_.devices["R1"]
        lab_.devices["R1"] = replace(st, vlans=DEFAULT + (VlanEntry(30, "LAB"),))
    lab.before_run = student
    r = restore_ios(lab, good(vlans=WANT), store)
    assert r.outcome == "refused-stale" and len(lab.ran) == 1


def test_config_only_chunks_have_no_vlan_guard(store):
    lab = FakeLab(devices={"R1": DeviceState(ID, BROKEN, DEFAULT)})
    restore_ios(lab, good(vlans=DEFAULT), store)
    assert [k for k, _ in lab.ran[0].guard.expect] == ["config"]


# 9 -- a restarting device is not "deleted" ---------------------------------------------------

def test_restarting_device_is_named_as_restarting(store):
    lab = FakeLab(devices={}, restarting=("R1",))
    r = restore_ios(lab, good(), store)
    assert r.outcome == "refused" and r.detail == "R1 is restarting; try again when it has booted"
    entry = {"scope": "ios", "device": "R1", "key": device_key(ID), "to": "x" * 64}
    assert redo(lab, entry, store).detail == "R1 is restarting; try again when it has booted"


def test_restarting_other_device_is_not_called_deleted(store):
    lab = FakeLab(devices={}, restarting=("SW9",))
    r = restore_ios(lab, good(), store)
    assert r.outcome == "refused" and "restarting" in r.detail and "deleted" not in r.detail
    assert restore_ios(FakeLab(devices={}), new_snapshot(R1, (), DeviceIdentity("2911", "S1", "R1"), source="t"),
                       store).detail.endswith("rewind")
