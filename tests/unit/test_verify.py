from pathlib import Path

from ciscopktrewind.model import DeviceIdentity, VlanEntry
from ciscopktrewind.store import new_snapshot
from ciscopktrewind.verify import verify

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
ID = DeviceIdentity("2911", "S1", "R1")
V = (VlanEntry(10, "STAFF"),)


def target(vlans=()):
    return new_snapshot(R1, vlans, ID, source="test", taken_at="2026-12-01T00:00:00Z")


def test_identical_is_verified_and_exact():
    r = verify(R1, (), target())
    assert (r.status, r.exact, r.semantic, r.residual) == ("verified", True, True, ())


def test_reordered_interface_lines_are_verified_but_not_exact():
    a, b = " ip address 10.0.0.1 255.255.255.252\n", " duplex auto\n"
    assert a + b in R1
    r = verify(R1.replace(a + b, b + a), (), target())
    assert r.status == "verified" and r.semantic and not r.exact
    assert "differently" in r.detail


def test_leftover_difference_is_a_mismatch_with_redacted_residual():
    r = verify(R1.replace(" password 7 0822455D0A16", " password 7 0822404F1A0A"), (), target())
    assert r.status == "mismatch" and not r.semantic
    assert any("password" in c for c in r.residual)
    assert not any("0822455D0A16" in c for c in r.residual)


def test_rejected_commands_are_never_verified():
    r = verify(R1, (), target(), rejected=1)
    assert r.status == "rejected" and not r.verified


def test_unreadable_device_is_unverified():
    assert verify(None, None, target()).status == "unverified"


def test_vlans_are_checked():
    assert verify(R1, V, target(V)).status == "verified"
    assert verify(R1, (), target(V)).status == "mismatch"


def test_unknown_vlan_table_is_not_silently_verified():
    r = verify(R1, None, target(V))
    assert r.status == "unverified" and "VLAN" in r.detail


def test_snapshot_without_vlans_compares_config_only():
    r = verify(R1, (VlanEntry(10, "STAFF"), VlanEntry(20, "GUEST")), target(()))
    assert r.status == "verified" and r.exact
