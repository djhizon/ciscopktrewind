"""The planner against the twelve student mistakes from spike 1 (real PT capture of R1),
plus the rules those cases exercise. A plan is judged by the commands it would type.
"""

from pathlib import Path

import pytest

from ciscopktrewind.model import VlanEntry
from ciscopktrewind.plan import diff_is_empty, plan, to_commands

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()


def cmds(current: str, target: str = R1, **kw) -> list[tuple[str, str]]:
    return to_commands(plan(current, target, **kw))


def lines(current: str, target: str = R1, **kw) -> list[str]:
    return [c for _, c in cmds(current, target, **kw)]


def sub(old: str, new: str, text: str = R1) -> str:
    assert old in text, f"fixture drifted: {old!r} not in capture"
    return text.replace(old, new, 1)


# --- spike 1, the nine cases hier_config already got right ----------------------

def test_nothing_to_do():
    assert cmds(R1) == []
    assert diff_is_empty(R1, R1)


def test_shutdown_wrong_port():
    broken = sub("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n")
    assert cmds(broken) == [("global", "interface GigabitEthernet0/1"), ("", "no shutdown")]


def test_removed_ospf_network():
    broken = sub(" network 10.0.0.0 0.0.0.3 area 0\n", "")
    assert cmds(broken) == [("global", "router ospf 1"), ("", "network 10.0.0.0 0.0.0.3 area 0")]


def test_wrong_wildcard_mask():
    broken = sub(" network 192.168.1.0 0.0.0.255 area 0", " network 192.168.1.0 0.0.0.254 area 0")
    assert cmds(broken) == [
        ("global", "router ospf 1"), ("", "no network 192.168.1.0 0.0.0.254 area 0"),
        ("global", "router ospf 1"), ("", "network 192.168.1.0 0.0.0.255 area 0"),
    ]


def test_changed_interface_ip_is_overwritten_not_negated():
    broken = sub("ip address 10.0.0.1 255.255.255.252", "ip address 10.0.0.2 255.255.255.252")
    assert cmds(broken) == [("global", "interface GigabitEthernet0/1"), ("", "ip address 10.0.0.1 255.255.255.252")]


def test_acl_applied_in_the_wrong_direction():
    broken = sub(" ip access-group 101 in", " ip access-group 101 out")
    assert cmds(broken) == [
        ("global", "interface GigabitEthernet0/0"), ("", "no ip access-group 101 out"),
        ("global", "interface GigabitEthernet0/0"), ("", "ip access-group 101 in"),
    ]


def test_removed_whole_ospf_process_comes_back_in_order():
    start = R1.index("router ospf 1")
    block = R1[start:R1.index("!", start)]
    broken = R1.replace(block, "", 1)
    got = lines(broken)
    assert got == [ln.strip() for ln in block.strip().splitlines()]


def test_extra_static_route():
    broken = sub("ip classless\n", "ip classless\nip route 0.0.0.0 0.0.0.0 10.0.0.9\n")
    assert cmds(broken) == [("global", "no ip route 0.0.0.0 0.0.0.0 10.0.0.9")]


def test_deleted_acl_still_applied():
    broken = sub("access-list 101 deny tcp any any eq telnet\naccess-list 101 permit ip any any\n", "")
    assert lines(broken) == ["access-list 101 deny tcp any any eq telnet", "access-list 101 permit ip any any"]


def test_changed_vty_password_is_overwritten():
    broken = sub(" password 7 0822455D0A16", " password 7 0822404F1A0A")
    assert cmds(broken) == [("global", "line vty 0 4"), ("", "password 7 0822455D0A16")]


def test_deleted_dhcp_pool():
    start = R1.index("ip dhcp pool LAN1")
    block = R1[start:R1.index("!", start)]
    broken = R1.replace(block, "", 1)
    assert lines(broken) == [ln.strip() for ln in block.strip().splitlines()]


# --- spike 1, the three cases hier_config got wrong -----------------------------

ACL = "access-list 101 deny tcp any any eq telnet\naccess-list 101 permit ip any any\n"


def test_numbered_acl_added_line_rebuilds_instead_of_deleting_the_acl():
    # hier_config emitted `no access-list 101 deny ip any any`, which deletes ALL of ACL 101.
    broken = sub(ACL, "access-list 101 deny tcp any any eq telnet\naccess-list 101 deny ip any any\naccess-list 101 permit ip any any\n")
    assert lines(broken) == ["no access-list 101", "access-list 101 deny tcp any any eq telnet", "access-list 101 permit ip any any"]


def test_numbered_acl_lost_first_line_rebuilds_in_order():
    # hier_config re-added the line at the END, so telnet was no longer blocked.
    broken = sub(ACL, "access-list 101 permit ip any any\n")
    assert lines(broken) == ["no access-list 101", "access-list 101 deny tcp any any eq telnet", "access-list 101 permit ip any any"]


def test_ospf_network_order_is_cosmetic_when_ranges_do_not_overlap():
    a, b = " network 192.168.1.0 0.0.0.255 area 0\n", " network 10.0.0.0 0.0.0.3 area 0\n"
    swapped = sub(a + b, b + a)
    assert cmds(swapped) == []
    assert diff_is_empty(swapped, R1)


def test_ospf_network_order_matters_when_ranges_overlap():
    # 10.0.0.0/0.0.0.255 contains 10.0.0.0/0.0.0.3: the first match decides the area.
    target = sub(" network 10.0.0.0 0.0.0.3 area 0\n", " network 10.0.0.0 0.0.0.3 area 1\n network 10.0.0.0 0.0.0.255 area 0\n")
    current = sub(" network 10.0.0.0 0.0.0.3 area 0\n", " network 10.0.0.0 0.0.0.255 area 0\n network 10.0.0.0 0.0.0.3 area 1\n")
    assert not diff_is_empty(current, target)
    got = cmds(current, target)
    assert got[-2:] == [("global", "router ospf 1"), ("", "network 10.0.0.0 0.0.0.255 area 0")]
    assert ("", "no network 10.0.0.0 0.0.0.255 area 0") in got


# --- other rules ----------------------------------------------------------------

def test_references_are_removed_before_definitions_and_definitions_added_before_references():
    current = sub("interface GigabitEthernet0/2\n", "interface GigabitEthernet0/2\n ip access-group 102 in\n")
    current = sub("access-list 101 permit ip any any\n", "access-list 101 permit ip any any\naccess-list 102 permit ip any any\n", current)
    got = lines(current)
    assert got.index("no ip access-group 102 in") < got.index("no access-list 102")
    # and the reverse direction
    got = lines(R1, current)
    assert got.index("access-list 102 permit ip any any") < got.index("ip access-group 102 in")


def test_physical_interfaces_and_lines_are_never_negated():
    target = R1.replace("interface GigabitEthernet0/2\n", "", 1)  # can't delete a physical port
    got = lines(R1, target)
    assert "no interface GigabitEthernet0/2" not in got


def test_subinterfaces_can_be_deleted():
    current = sub("interface Vlan1\n", "interface GigabitEthernet0/0.10\n encapsulation dot1Q 10\n!\ninterface Vlan1\n")
    assert lines(current) == ["no interface GigabitEthernet0/0.10"]


def test_banner_is_replaced_whole_and_retyped_with_a_safe_delimiter():
    # IOS *prints* ^C, but typing "^C" makes PT take "^" as the delimiter and
    # garble the banner (seen 2026-12-01). Retype with a char the text doesn't use.
    broken = sub("Second line^C", "Changed^C")
    assert lines(broken) == ["banner motd #Authorized access only, lab R1\nSecond line#"]


def test_banner_delimiter_avoids_characters_in_the_text():
    target = sub("Second line^C", "Second line # here^C")
    got = lines(R1, target)
    assert len(got) == 1 and got[0].startswith("banner motd %") and got[0].endswith("%")


def test_removed_banner_is_negated_by_type():
    target = R1.replace("banner motd ^CAuthorized access only, lab R1\nSecond line^C\n", "", 1)
    assert lines(R1, target) == ["no banner motd"]


def test_description_removed_by_key():
    target = sub(" description uplink, to core\n", "")
    assert cmds(R1, target) == [("global", "interface GigabitEthernet0/2"), ("", "no description")]


def test_default_marker_lines_are_replaced_not_negated():
    current = sub("service password-encryption", "no service password-encryption")
    assert lines(current) == ["service password-encryption"]
    assert lines(R1, current) == ["no service password-encryption"]


def test_plan_never_sends_end():
    # Spike 2: `end` prints %SYS-5-CONFIG_I into a typing student's console.
    broken = sub(ACL, "")
    assert "end" not in lines(broken)


# --- VLANs (spike 3: not in running-config on PT's 2960) ------------------------

V = [VlanEntry(1, "default"), VlanEntry(10, "STAFF"), VlanEntry(20, "GUEST")]


def test_deleted_vlan_is_recreated_before_ports_use_it():
    got = cmds(R1, R1, current_vlans=V[:2], target_vlans=V)
    assert got == [("global", "vlan 20"), ("", "name GUEST")]


def test_renamed_vlan():
    wrong = [V[0], VlanEntry(10, "WRONG"), V[2]]
    assert cmds(R1, R1, current_vlans=wrong, target_vlans=V) == [("global", "vlan 10"), ("", "name STAFF")]


def test_extra_vlan_removed_and_default_vlans_left_alone():
    got = cmds(R1, R1, current_vlans=V + [VlanEntry(30, "X"), VlanEntry(1002, "fddi-default")], target_vlans=V)
    assert got == [("global", "no vlan 30")]


def test_unknown_vlan_table_means_no_vlan_steps():
    assert cmds(R1, R1, current_vlans=None, target_vlans=V) == []


@pytest.mark.parametrize("bad", ["reload", "erase startup-config", "copy run start", "do show run", "delete flash:x"])
def test_dangerous_target_lines_are_refused(bad):
    from ciscopktrewind.plan import UnsafePlanError
    with pytest.raises(UnsafePlanError):
        plan(R1, R1 + bad + "\n")
