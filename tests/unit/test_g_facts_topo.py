"""restore_facts, apply_topology and redo (package G), against fakes of packages C and D."""

import pytest

from ciscopktrewind import topology as topomod
from ciscopktrewind.apply import LAB_CHANGED, apply_topology, plan_hash, redo, restore_facts, reversed_change
from ciscopktrewind.facts import FactChange
from ciscopktrewind.ops import Guard, Op
from ciscopktrewind.store import SnapshotStore, device_key, new_snapshot
from ciscopktrewind.transports import DeviceState, TopoLink, Topology
from ciscopktrewind.verify import topology_reached

from test_g_support import ID, PC_ID, R1, BROKEN, FakeLab, ios_lab, patch_facts, topo_device

IP = "port.FastEthernet0.ip"
GW = "host.gateway"
FTP = "svc.ftp.user.bob.password"
MAIL = "svc.email.account.ann"


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


@pytest.fixture(autouse=True)
def facts_engine(monkeypatch):
    patch_facts(monkeypatch)


def pc_lab(facts, unread=(), **kw):
    st = DeviceState(PC_ID, "", None, facts=tuple(sorted(facts.items())), unread=unread)
    return FakeLab(hosts={"PC1": st}, **kw)


STUDENT = (FactChange(IP, "192.168.1.50", "10.9.9.9"), FactChange(GW, "192.168.1.1", "10.9.9.1"))
NOW = {IP: "10.9.9.9", GW: "10.9.9.1"}


# --- facts ---------------------------------------------------------------------------------

def test_facts_undo_runs_ops_in_order_and_checks(store):
    lab = pc_lab(NOW)
    r = restore_facts(lab, "PC1", STUDENT, store)
    assert r.outcome == "checked" and r.ok
    assert dict(lab.hosts["PC1"].facts) == {IP: "192.168.1.50", GW: "192.168.1.1"}
    assert len(r.op_ids) == len(lab.ran) == 2
    assert all(op.guard.serial == "PC1SERIAL" for op in lab.ran)
    assert lab.reads == ["fast", "fast"]


def test_facts_safety_snapshot_is_saved_before_any_op(store):
    facts = {**NOW, "port.FastEthernet1.dhcp": True, "port.FastEthernet1.ip": "169.254.3.3",
             "port.FastEthernet1.mask": "255.255.0.0"}
    lab = pc_lab(facts)
    seen = []
    lab.before_run = lambda lab_, op: seen.append(len(store.history(PC_ID)))
    r = restore_facts(lab, "PC1", STUDENT, store)
    assert r.outcome == "checked" and seen[0] == 1
    snap = store.load(PC_ID, r.safety_snapshot_id)
    kept = dict(snap.facts)
    assert kept[IP] == "10.9.9.9" and kept["port.FastEthernet1.dhcp"] is True
    assert "port.FastEthernet1.ip" not in kept and "port.FastEthernet1.mask" not in kept  # volatile


def test_no_safety_snapshot_when_nothing_is_sent(store):
    lab = pc_lab(NOW)
    r = restore_facts(lab, "PC1", STUDENT, store, dry_run=True)
    assert r.safety_snapshot_id is None and store.history(PC_ID) == []


def test_service_keys_read_the_full_tier(store):
    lab = pc_lab({"svc.dns.a.www": "10.0.0.9"})
    r = restore_facts(lab, "PC1", (FactChange("svc.dns.a.www", "10.0.0.5", "10.0.0.9"),), store)
    assert r.outcome == "checked" and lab.reads == ["full", "full"]


def test_cant_undo_refuses_with_rewind_and_sends_nothing(store):
    lab = pc_lab({MAIL: "pw"})
    r = restore_facts(lab, "PC1", (FactChange(MAIL, None, "pw"),), store)
    assert r.outcome == "refused" and "rewind" in r.detail and lab.ran == []
    assert r.cant_undo == ("email account ann",)


def test_device_changed_again_since_is_refused_stale(store):
    lab = pc_lab({IP: "172.16.0.1", GW: "10.9.9.1"})
    r = restore_facts(lab, "PC1", STUDENT, store)
    assert r.outcome == "refused-stale" and "IP address" in r.detail and lab.ran == []


def test_stops_at_first_non_applied_outcome(store):
    lab = pc_lab(NOW, script=["applied", "expired", "applied"])
    changes = STUDENT + (FactChange("port.FastEthernet0.mtu", 1400, 1500),)
    lab.hosts["PC1"] = DeviceState(PC_ID, "", None, facts=tuple(sorted({**NOW, "port.FastEthernet0.mtu": 1500}.items())))
    r = restore_facts(lab, "PC1", changes, store)
    assert len(lab.ran) == 2 and r.outcome == "partial"
    assert r.residual and all("192" not in x for x in r.residual)


def test_first_op_refused_stale_is_reported_plainly(store):
    lab = pc_lab(NOW)
    lab.before_run = lambda lab_, op: lab_.hosts.update(
        PC1=DeviceState(PC_ID, "", None, facts=((GW, "10.9.9.1"), (IP, "10.1.1.1"))))
    r = restore_facts(lab, "PC1", STUDENT, store)
    assert r.outcome == "refused-stale" and len(lab.ran) == 1 and "nothing was changed" in r.detail


def test_unknown_is_reconciled_never_resent(store):
    lab = pc_lab(NOW, script=["applied", "unknown-done"])
    assert restore_facts(lab, "PC1", STUDENT, store).outcome == "checked" and len(lab.ran) == 2
    lab = pc_lab(NOW, script=["unknown-not-done"])
    r = restore_facts(lab, "PC1", STUDENT, store)
    assert r.outcome == "not-applied" and len(lab.ran) == 1


def test_secret_values_never_reach_the_result(store):
    lab = pc_lab({FTP: "newsecret"}, script=["unknown-not-done"])
    r = restore_facts(lab, "PC1", (FactChange(FTP, "oldsecret", "newsecret"),), store, dry_run=True)
    text = repr(r) + " ".join(r.steps) + r.detail
    assert "oldsecret" not in text and "newsecret" not in text


def test_plan_hash_changes_when_lab_changes(store):
    lab = pc_lab(NOW)
    preview = restore_facts(lab, "PC1", STUDENT, store, dry_run=True)
    assert preview.outcome == "planned" and preview.steps and lab.ran == []
    # the same request on the same lab gives the same hash...
    same = restore_facts(lab, "PC1", STUDENT, store, dry_run=True)
    assert same.plan_hash == preview.plan_hash
    # ...but a different target is
    other = restore_facts(lab, "PC1", STUDENT[:1], store, dry_run=True)
    assert other.plan_hash != preview.plan_hash
    r = restore_facts(lab, "PC1", STUDENT[:1], store, expected_plan_hash=preview.plan_hash)
    assert r.outcome == "refused-stale" and r.detail == LAB_CHANGED and lab.ran == []


def test_secret_fact_values_are_hashed_in_plan_hash():
    a = plan_hash(fact_changes=(FactChange(FTP, "x1", "y"),))
    b = plan_hash(fact_changes=(FactChange(FTP, "x2", "y"),))
    assert a != b and len(a) == 16


def test_target_facts_mode_scoped_by_keys(store):
    lab = pc_lab({**NOW, "host.dns": "8.8.8.8"})
    target = ((GW, "192.168.1.1"), (IP, "192.168.1.50"), ("host.dns", "1.1.1.1"))
    r = restore_facts(lab, "PC1", target, store, keys=("port.FastEthernet0", GW))
    assert r.outcome == "checked"
    assert dict(lab.hosts["PC1"].facts)["host.dns"] == "8.8.8.8"           # out of scope: untouched


def test_empty_target_never_removes_everything(store):
    lab = pc_lab(NOW)
    assert restore_facts(lab, "PC1", (), store).outcome == "nothing-to-do" and lab.ran == []


def test_found_by_key_not_name(store):
    lab = pc_lab(NOW)
    r = restore_facts(lab, "OldName", STUDENT, store, key=device_key(PC_ID))
    assert r.outcome == "checked"
    assert restore_facts(lab, "PC1", STUDENT, store, key="0" * 32).outcome == "refused"


def test_unread_keys_are_not_touched(store):
    lab = pc_lab(NOW, unread=("port.",))
    r = restore_facts(lab, "PC1", STUDENT, store)
    assert r.outcome == "failed" and lab.ran == []


# --- topology ------------------------------------------------------------------------------

A, B = "a" * 32, "b" * 32
LINK = {"a_key": A, "a_port": "FastEthernet0", "b_key": B, "b_port": "FastEthernet0/1", "cable": "8100"}


def canvas(links=(), **over):
    pc = topo_device(A, over.get("name", "PC1"), x=over.get("x", 10.0), y=over.get("y", 20.0),
                     power=over.get("power", True))
    sw = topo_device(B, "SW1")
    return Topology((pc, sw), tuple(links))


def fake_inverse_ops(change, current):
    names = {d.key: d.name for d in current.devices}
    if change.kind == "device-removed":
        return (), "a deleted device can only come back with rewind"
    if change.kind == "link-removed":
        b = change.before
        return (Op("op1", "link_create", A, names[A], {"a_port": b["a_port"], "b_key": B, "b_name": names[B],
                                                       "b_port": b["b_port"], "cable": b["cable"]},
                   Guard(serial="S", expect=(("link:" + b["a_port"], ""),))),), ""
    if change.kind == "link-added":
        return (Op("op1", "link_delete", A, names[A], {"a_port": change.after["a_port"]}, Guard(serial="S")),), ""
    if change.kind == "device-renamed":
        return (Op("op1", "device_rename", A, names[A], {"new_name": change.before["name"]}, Guard(serial="S")),), ""
    if change.kind == "device-moved":
        return (Op("op1", "device_move", A, names[A], dict(change.before), Guard(serial="S")),), ""
    raise AssertionError(change.kind)


@pytest.fixture(autouse=True)
def topo_engine(monkeypatch):
    monkeypatch.setattr(topomod, "inverse_ops", fake_inverse_ops)
    monkeypatch.setattr(topomod, "describe", lambda c: f"{c.kind} on PC1")


def test_unplugged_cable_is_put_back_and_checked():
    change = topomod.TopoChange("link-removed", A, dict(LINK), {})
    lab = FakeLab(topology=canvas())
    r = apply_topology(lab, change)
    assert r.outcome == "checked" and len(lab.ran) == 1 and r.op_ids == ("op1",)
    assert topology_reached(change, lab.topology)


def test_refusal_reason_is_passed_through():
    change = topomod.TopoChange("device-removed", A, {"name": "PC1"}, {})
    lab = FakeLab(topology=canvas())
    r = apply_topology(lab, change)
    assert r.outcome == "refused" and "rewind" in r.detail and lab.ran == []


def test_rename_and_move_are_checked():
    lab = FakeLab(topology=canvas(name="Lab-PC"))
    r = apply_topology(lab, topomod.TopoChange("device-renamed", A, {"name": "PC1"}, {"name": "Lab-PC"}))
    assert r.outcome == "checked"
    lab = FakeLab(topology=canvas(x=300.0, y=40.0))
    r = apply_topology(lab, topomod.TopoChange("device-moved", A, {"x": 10.0, "y": 20.0}, {"x": 300.0, "y": 40.0}))
    assert r.outcome == "checked"


def test_topology_unknown_untouched_is_not_applied_and_not_resent():
    change = topomod.TopoChange("link-removed", A, dict(LINK), {})
    lab = FakeLab(topology=canvas(), script=["unknown-not-done"])
    r = apply_topology(lab, change)
    assert r.outcome == "not-applied" and len(lab.ran) == 1
    lab = FakeLab(topology=canvas(), script=["unknown-done"])
    assert apply_topology(lab, change).outcome == "checked" and len(lab.ran) == 1


def test_topology_plan_hash_and_dry_run():
    change = topomod.TopoChange("link-removed", A, dict(LINK), {})
    lab = FakeLab(topology=canvas())
    p = apply_topology(lab, change, dry_run=True)
    assert p.outcome == "planned" and lab.ran == []
    # someone plugged a different cable meanwhile: the plan (its guard/args) differs
    other = topomod.TopoChange("link-removed", A, {**LINK, "cable": "8101"}, {})
    r = apply_topology(lab, other, expected_plan_hash=p.plan_hash)
    assert r.outcome == "refused-stale" and r.detail == LAB_CHANGED and lab.ran == []
    assert apply_topology(lab, change, expected_plan_hash=p.plan_hash).outcome == "checked"


def test_link_reached_needs_same_cable_type():
    change = topomod.TopoChange("link-removed", A, dict(LINK), {})
    wrong = canvas(links=(TopoLink(A, "FastEthernet0", B, "FastEthernet0/1", "8101"),))
    right = canvas(links=(TopoLink(A, "FastEthernet0", B, "FastEthernet0/1", "8100"),))
    assert not topology_reached(change, wrong) and topology_reached(change, right)


# --- redo ----------------------------------------------------------------------------------

def test_redo_topology_reapplies_the_change():
    plugged = topomod.TopoChange("link-removed", A, dict(LINK), {})      # student unplugged; undo plugged back
    lab = FakeLab(topology=canvas(links=(TopoLink(A, "FastEthernet0", B, "FastEthernet0/1", "8100"),)))
    entry = {"scope": "topology", "op": {"kind": plugged.kind, "device_key": A, "before": plugged.before,
                                         "after": plugged.after}}
    r = redo(lab, entry, None)
    assert r.outcome == "checked" and lab.topology.links == ()
    assert reversed_change(reversed_change(plugged)) == plugged


def test_redo_ios_goes_to_the_change_to_snapshot(store):
    after = new_snapshot(BROKEN, (), ID, source="watch")
    store.save(after)
    lab = ios_lab(config=R1)                                             # undo took R1 back
    entry = {"scope": "ios", "device": "R1", "key": device_key(ID), "from": "x" * 64, "to": after.id}
    preview = redo(lab, entry, store, dry_run=True)
    assert preview.outcome == "planned"
    r = redo(lab, entry, store, expected_plan_hash=preview.plan_hash)
    assert r.outcome == "verified" and " shutdown\n" in lab.devices["R1"].config_text
    assert len(lab.ran) == 1 and lab.ran[0].guard.serial == "S1"


def test_redo_missing_device_is_refused(store):
    entry = {"scope": "ios", "device": "R1", "key": "0" * 32, "to": "x" * 64}
    assert redo(ios_lab(), entry, store).outcome == "refused"
