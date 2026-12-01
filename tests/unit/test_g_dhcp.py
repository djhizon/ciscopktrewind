"""Static -> DHCP -> undo, through restore_facts with package C's real facts engine."""

from ciscopktrewind import facts
from ciscopktrewind.apply import restore_facts
from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import DeviceState

from test_g_support import PC_ID, FakeLab

P = "port.FastEthernet0."
STATIC = {P + "dhcp": False, P + "ip": "192.168.1.50", P + "mask": "255.255.255.0",
          "host.gateway": "192.168.1.1", "host.dns": "192.168.1.10"}
LEASED = {P + "dhcp": True, P + "ip": "10.0.0.23", P + "mask": "255.0.0.0",
          "host.gateway": "10.0.0.1", "host.dns": "10.0.0.2"}


def lab_with(values):
    return FakeLab(hosts={"PC1": DeviceState(PC_ID, "", None, facts=tuple(sorted(values.items())))})


def test_undo_dhcp_turned_on_puts_the_static_values_back(tmp_path):
    student = facts.diff(tuple(sorted(STATIC.items())), tuple(sorted(LEASED.items())))
    assert any(c.key == P + "dhcp" for c in student)
    lab = lab_with(LEASED)
    r = restore_facts(lab, "PC1", student, SnapshotStore(tmp_path / "s"))
    assert r.outcome == "checked", r.detail
    assert dict(lab.hosts["PC1"].facts) == STATIC
    assert lab.ran and r.safety_snapshot_id


def test_leased_keys_skip_the_drift_check_but_others_do_not(tmp_path):
    student = facts.diff(tuple(sorted(STATIC.items())), tuple(sorted(LEASED.items())))
    moved = {**LEASED, P + "dhcp": False}            # someone turned DHCP off again meanwhile
    lab = lab_with(moved)
    r = restore_facts(lab, "PC1", student, SnapshotStore(tmp_path / "s"))
    assert r.outcome == "refused-stale" and lab.ran == []
