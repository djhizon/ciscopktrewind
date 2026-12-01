"""The restore flow against a scripted device: it replays states we give it and
records what was typed. Not a simulator (ADR 8): it can't tell if a command works,
only whether the flow around it is safe."""

from pathlib import Path

import pytest

from ciscopktrewind.apply import RestoreRefused, restore
from ciscopktrewind.model import DeviceIdentity, VlanEntry
from ciscopktrewind.store import SnapshotStore, new_snapshot
from ciscopktrewind.transports import CommandResult, DeviceState, TransportError

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
BROKEN = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
ID = DeviceIdentity("2911", "S1", "R1")


class ScriptedDevice:
    def __init__(self, states, statuses=None, fail_read_at=None, identity=ID):
        self.states = list(states)
        self.statuses = statuses
        self.fail_read_at = fail_read_at
        self.identity = identity
        self.reads = 0
        self.typed = []

    def read_state(self):
        self.reads += 1
        if self.fail_read_at == self.reads:
            raise TransportError("bridge timed out")
        text = self.states[min(self.reads - 1, len(self.states) - 1)]
        return DeviceState(self.identity, text, None)

    def apply(self, commands):
        self.typed.extend(commands)
        st = self.statuses or [0] * len(commands)
        return [CommandResult(c, s) for (_, c), s in zip(commands, st)]


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def good(origin="captured", vlans=()):
    return new_snapshot(R1, vlans, ID, source="test", origin=origin, taken_at="2026-12-01T00:00:00Z")


def test_happy_path_types_the_plan_and_verifies(store):
    dev = ScriptedDevice([BROKEN, BROKEN, R1])
    r = restore(dev, good(), store)
    assert r.outcome == "verified" and r.verification.exact
    assert dev.typed == [("global", "interface GigabitEthernet0/1"), ("", "no shutdown")]
    assert ("", "end") not in dev.typed and ("global", "end") not in dev.typed


def test_a_safety_snapshot_is_stored_before_anything_is_typed(store):
    dev = ScriptedDevice([BROKEN, BROKEN, R1])
    r = restore(dev, good(), store)
    before = store.load(ID, r.safety_snapshot_id)
    assert before.config_text == BROKEN
    sources = [h.source for h in store.history(ID)]
    assert sources[0].endswith("before restore") and sources[-1].endswith("after restore")


def test_wrong_device_is_refused_before_typing(store):
    dev = ScriptedDevice([BROKEN], identity=DeviceIdentity("2911", "OTHER", "R1"))
    with pytest.raises(RestoreRefused, match="device is"):
        restore(dev, good(), store)
    assert dev.typed == []


def test_imported_snapshot_needs_confirmation(store):
    dev = ScriptedDevice([BROKEN, BROKEN, R1])
    with pytest.raises(RestoreRefused, match="imported"):
        restore(dev, good(origin="imported"), store)
    assert dev.typed == []
    assert restore(ScriptedDevice([BROKEN, BROKEN, R1]), good(origin="imported"), store,
                   confirm_imported=True).outcome == "verified"


def test_stale_plan_is_refused(store):
    student_typed_meanwhile = BROKEN.replace("hostname R1", "hostname R9")
    dev = ScriptedDevice([BROKEN, student_typed_meanwhile])
    with pytest.raises(RestoreRefused, match="changed"):
        restore(dev, good(), store)
    assert dev.typed == []


def test_dry_run_types_nothing(store):
    dev = ScriptedDevice([BROKEN])
    r = restore(dev, good(), store, dry_run=True)
    assert r.outcome == "planned" and dev.typed == [] and r.plan.steps


def test_nothing_to_do(store):
    r = restore(ScriptedDevice([R1]), good(), store)
    assert r.outcome == "nothing-to-do" and r.verification.verified


def test_rejected_command_is_a_failure_even_if_the_config_looks_right(store):
    dev = ScriptedDevice([BROKEN, BROKEN, R1], statuses=[0, 2])
    r = restore(dev, good(), store)
    assert r.outcome == "failed" and r.verification.status == "rejected"
    assert [x.command for x in r.rejected] == ["no shutdown"]


def test_device_that_did_not_change_is_a_failure(store):
    r = restore(ScriptedDevice([BROKEN, BROKEN, BROKEN]), good(), store)
    assert r.outcome == "failed" and r.verification.status == "mismatch"


def test_unreadable_after_restore_is_reported_not_assumed(store):
    r = restore(ScriptedDevice([BROKEN, BROKEN, R1], fail_read_at=3), good(), store)
    assert r.outcome == "failed" and r.verification.status == "unverified"


def test_device_without_vlan_table_does_not_plan_vlan_changes(store):
    dev = ScriptedDevice([BROKEN, BROKEN, R1])
    r = restore(dev, good(vlans=(VlanEntry(10, "STAFF"),)), store)
    assert not any("vlan" in c for _, c in dev.typed)
    assert r.verification.status == "unverified"            # VLANs couldn't be checked: say so


def test_snapshot_without_vlan_table_never_deletes_vlans(store):
    """A pasted config carries no VLAN table: that means unknown, not 'no VLANs'."""
    vlans = (VlanEntry(1, "default"), VlanEntry(10, "STAFF"), VlanEntry(20, "GUEST"))

    class Switch(ScriptedDevice):
        def read_state(self):
            s = super().read_state()
            return DeviceState(s.identity, s.config_text, vlans)

    dev = Switch([BROKEN, BROKEN, R1])
    restore(dev, good(origin="imported"), store, confirm_imported=True)
    assert not any(c.startswith("no vlan") for _, c in dev.typed)


def test_dry_run_saves_nothing_and_works_for_imported_snapshots(store):
    r = restore(ScriptedDevice([BROKEN]), good(origin="imported"), store, dry_run=True)
    assert r.outcome == "planned" and store.history(ID) == []
