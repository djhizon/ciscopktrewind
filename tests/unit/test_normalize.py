from ciscopktrewind.model import VlanEntry
from ciscopktrewind.normalize import canonical, config_digest, state_digest

CAPTURE = "Building configuration...\n\nCurrent configuration : 940 bytes\n!\nhostname R1\n!\ninterface Gi0/0\n no shutdown\n!\nend\n"


def test_canonical_drops_noise():
    assert canonical(CAPTURE) == "hostname R1\ninterface Gi0/0\n no shutdown\n"


def test_canonical_is_idempotent():
    assert canonical(canonical(CAPTURE)) == canonical(CAPTURE)


def test_byte_count_alone_does_not_change_the_digest():
    other = CAPTURE.replace("940 bytes", "1203 bytes")
    assert config_digest(other) == config_digest(CAPTURE)


def test_a_real_change_changes_the_digest():
    assert config_digest(CAPTURE.replace(" no shutdown", " shutdown")) != config_digest(CAPTURE)


def test_line_order_is_a_real_change():
    a = "access-list 101 deny tcp any any eq telnet\naccess-list 101 permit ip any any\n"
    b = "access-list 101 permit ip any any\naccess-list 101 deny tcp any any eq telnet\n"
    assert config_digest(a) != config_digest(b)


def test_vlans_are_part_of_the_state():
    # PT 2960: deleting a VLAN leaves running-config untouched (spike 3).
    vlans = [VlanEntry(1, "default"), VlanEntry(10, "STAFF"), VlanEntry(20, "GUEST")]
    assert state_digest(CAPTURE, vlans) != state_digest(CAPTURE, vlans[:2])
    assert state_digest(CAPTURE, vlans) != state_digest(CAPTURE, [VlanEntry(1, "default"), VlanEntry(10, "WRONG"), VlanEntry(20, "GUEST")])


def test_vlan_listing_order_does_not_matter():
    a = [VlanEntry(20, "GUEST"), VlanEntry(10, "STAFF")]
    assert state_digest(CAPTURE, a) == state_digest(CAPTURE, list(reversed(a)))
