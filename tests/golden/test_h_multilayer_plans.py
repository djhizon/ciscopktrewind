"""Package H golden plans for a multilayer switch (Catalyst 3560-24PS on PT 9.0.0):
before -> after -> the exact commands typed.

`mls1-3560.base` and `mls1-3560.l3` are REAL PT captures (the lead's). The
`synthetic-3560/` capture is hand-built (see its README) and must be replaced
with a real one; its goldens then need rechecking.

Expected lists use a short form: "A | b | c" is ("global", "A"), ("", "b"), ("", "c").
"""

import json
from pathlib import Path

import pytest

from ciscopktrewind.model import VlanEntry
from ciscopktrewind.plan import UnsafePlanError, diff_is_empty, plan, to_commands, typeable

CORPUS = Path(__file__).resolve().parents[2] / "corpus"
BASE = (CORPUS / "pt-9.0.0/mls1-3560.base.running-config.txt").read_text()
L3 = (CORPUS / "pt-9.0.0/mls1-3560.l3.running-config.txt").read_text()
FULL = (CORPUS / "synthetic-3560/mls1-3560.full.running-config.txt").read_text()
FULL_VLANS = [VlanEntry(v["number"], v["name"]) for v in
              json.loads((CORPUS / "synthetic-3560/mls1-3560.full.meta.json").read_text())["vlans"]]
BASE_VLANS = [v for v in FULL_VLANS if v.number in (1, 1002, 1003, 1004, 1005)]
V1_10 = [VlanEntry(1, "default"), VlanEntry(10, "STAFF")]


def x(*items: str) -> list[tuple[str, str]]:
    out = []
    for item in items:
        head, *rest = item.split(" | ")
        out.append(("global", head))
        out.extend(("", r) for r in rest)
    return out


def cmds(a, b, **kw):
    return to_commands(plan(a, b, **kw))


def sub(old, new, text=BASE):
    assert text.count(old) == 1, f"fixture drifted: {old!r}"
    return text.replace(old, new, 1)


def port(n, body, text=BASE):
    return sub(f"interface FastEthernet0/{n}\n!", f"interface FastEthernet0/{n}\n{body}!", text)


# --- the real PT captures ------------------------------------------------------

def test_real_base_to_l3():
    assert cmds(BASE, L3) == x(
        "ip routing",
        "interface FastEthernet0/2 | no switchport",
        "interface FastEthernet0/3 | switchport trunk encapsulation dot1q",
        "interface FastEthernet0/3 | switchport mode trunk",
        "interface Port-channel1",
        "router ospf 1 | log-adjacency-changes | network 10.10.10.0 0.0.0.255 area 0",
        "spanning-tree vlan 10 priority 4096",
        "interface Vlan10 | ip address 10.10.10.1 255.255.255.0 | no shutdown",
        "interface FastEthernet0/2 | ip address 10.20.20.1 255.255.255.252",
        "interface FastEthernet0/2 | duplex auto",
        "interface FastEthernet0/2 | speed auto",
        "interface FastEthernet0/4 | channel-group 1 mode active",
    )


def test_real_l3_to_base():
    assert cmds(L3, BASE) == x(
        "interface FastEthernet0/4 | no channel-group",
        "interface FastEthernet0/2 | no ip address",
        "interface FastEthernet0/2 | switchport",
        "interface FastEthernet0/3 | no switchport mode",
        "interface FastEthernet0/3 | no switchport trunk encapsulation",
        "no interface Port-channel1",
        "no interface Vlan10",
        "no router ospf 1",
        "no spanning-tree vlan 10 priority",
        "no ip routing",
    )


def test_real_captures_are_their_own_targets():
    assert diff_is_empty(BASE, BASE) and diff_is_empty(L3, L3)


# --- ip routing ----------------------------------------------------------------

def test_ip_routing_is_added_before_the_routing_protocol():
    target = sub("no profinet\n", "no profinet\nip routing\n")
    target = sub("ip classless\n", "router ospf 1\n log-adjacency-changes\n network 10.0.0.0 0.0.0.255 area 0\n!\n"
                 "ip classless\nip route 0.0.0.0 0.0.0.0 10.0.0.2\n", target)
    assert cmds(BASE, target) == x(
        "ip routing",
        "router ospf 1 | log-adjacency-changes | network 10.0.0.0 0.0.0.255 area 0",
        "ip route 0.0.0.0 0.0.0.0 10.0.0.2",
    )
    # and removed after them
    assert cmds(target, BASE) == x("no router ospf 1", "no ip route 0.0.0.0 0.0.0.0 10.0.0.2", "no ip routing")


def test_ip_routing_comes_before_routed_ports_and_svis():
    got = cmds(BASE, L3)
    assert got[0] == ("global", "ip routing")
    assert cmds(L3, BASE)[-1] == ("global", "no ip routing")


def test_router_with_routing_disabled_gets_it_back_first():
    # A router prints `no ip routing` when it's off; undoing that types `ip routing` first.
    R1 = (CORPUS / "pt-9.0.0/r1-2911.running-config.txt").read_text()
    broken = R1.replace("ip classless\n", "no ip routing\nip classless\n", 1)
    assert cmds(broken, R1)[0] == ("global", "ip routing")


# --- SVIs ----------------------------------------------------------------------

def test_new_svi_is_brought_up_explicitly_after_its_vlan():
    got = cmds(BASE, L3, current_vlans=[VlanEntry(1, "default")], target_vlans=V1_10)
    vlan_at = got.index(("global", "vlan 10"))
    svi_at = got.index(("global", "interface Vlan10"))
    assert vlan_at < svi_at
    assert got[svi_at:svi_at + 3] == x("interface Vlan10 | ip address 10.10.10.1 255.255.255.0 | no shutdown")


def test_new_svi_that_was_shut_stays_shut():
    target = sub("interface Vlan1\n", "interface Vlan20\n mac-address 00d0.d3e8.2602\n no ip address\n shutdown\n"
                 "!\ninterface Vlan1\n")
    # PT owns the MAC (S15) and a new SVI has no address: neither line is typed
    assert cmds(BASE, target) == x("interface Vlan20 | shutdown")


def test_svi_shut_by_mistake_is_brought_up():
    broken = sub(" ip address 10.10.10.1 255.255.255.0\n", " ip address 10.10.10.1 255.255.255.0\n shutdown\n", L3)
    assert cmds(broken, L3) == x("interface Vlan10 | no shutdown")
    assert cmds(L3, broken) == x("interface Vlan10 | shutdown")


def test_svi_ip_is_overwritten():
    broken = sub(" ip address 10.10.10.1 255.255.255.0", " ip address 10.10.10.2 255.255.255.0", L3)
    assert cmds(broken, L3) == x("interface Vlan10 | ip address 10.10.10.1 255.255.255.0")


def test_svi_removed_while_its_vlan_stays():
    extra = sub("interface Vlan1\n", "interface Vlan10\n mac-address 00d0.d3e8.2601\n no ip address\n!\ninterface Vlan1\n")
    assert cmds(extra, BASE, current_vlans=V1_10, target_vlans=V1_10) == x("no interface Vlan10")


def test_svi_mac_address_is_never_typed_or_compared():
    # S15: `mac-address X` and `no mac-address` on an SVI are rejected by PT, and a
    # re-created SVI gets its old MAC back. So a MAC difference is no difference.
    other_mac = sub("mac-address 00d0.d3e8.2601", "mac-address 0090.2bb9.7301", L3)
    assert cmds(other_mac, L3) == []
    no_mac = sub(" mac-address 00d0.d3e8.2601\n", "", L3)
    assert cmds(no_mac, L3) == [] and cmds(L3, no_mac) == []


def test_recreated_svi_from_the_s15_capture():
    pc = (CORPUS / "pt-9.0.0/s15-mls-portchannel.running-config.txt").read_text()
    without = pc.replace("interface Vlan10\n mac-address 0090.2bb9.7301\n no ip address\n!\n", "", 1)
    assert cmds(without, pc) == x("interface Vlan10 | no shutdown")
    assert cmds(pc, without) == x("no interface Vlan10")


def test_vlan1_is_never_deleted():
    target = BASE.replace("interface Vlan1\n no ip address\n shutdown\n", "", 1)
    assert ("global", "no interface Vlan1") not in cmds(BASE, target)


# --- routed ports --------------------------------------------------------------

ROUTED = " no switchport\n ip address 10.1.1.1 255.255.255.0\n duplex auto\n speed auto\n"
ACCESS = " switchport access vlan 10\n switchport mode access\n"
TRUNK = (" switchport trunk encapsulation dot1q\n switchport trunk native vlan 99\n"
         " switchport trunk allowed vlan 10,99\n switchport mode trunk\n")


def test_routed_port_back_to_access_restores_its_switchport_settings():
    assert cmds(port(1, ROUTED), port(1, ACCESS)) == x(
        "interface FastEthernet0/1 | no ip address",
        "interface FastEthernet0/1 | switchport",
        "interface FastEthernet0/1 | switchport mode access",
        "interface FastEthernet0/1 | switchport access vlan 10",
    )


def test_access_port_to_routed_sets_the_mode_before_the_address():
    assert cmds(port(1, ACCESS), port(1, ROUTED)) == x(
        "interface FastEthernet0/1 | no switchport access vlan",
        "interface FastEthernet0/1 | no switchport mode",
        "interface FastEthernet0/1 | no switchport",
        "interface FastEthernet0/1 | ip address 10.1.1.1 255.255.255.0",
        "interface FastEthernet0/1 | duplex auto",
        "interface FastEthernet0/1 | speed auto",
    )


def test_routed_port_back_to_trunk_restores_native_and_allowed():
    current = port(1, " no switchport\n no ip address\n duplex auto\n speed auto\n")
    assert cmds(current, port(1, TRUNK)) == x(
        "interface FastEthernet0/1 | switchport",
        "interface FastEthernet0/1 | switchport trunk encapsulation dot1q",
        "interface FastEthernet0/1 | switchport mode trunk",
        "interface FastEthernet0/1 | switchport trunk native vlan 99",
        "interface FastEthernet0/1 | switchport trunk allowed vlan 10,99",
    )


def test_settings_equal_on_both_sides_are_retyped_after_a_mode_change():
    # Whether IOS keeps a setting across a mode change doesn't matter: it's typed again.
    current = port(1, " description uplink\n no switchport\n no ip address\n duplex auto\n speed auto\n")
    target = port(1, " description uplink\n switchport access vlan 10\n switchport mode access\n")
    got = cmds(current, target)
    assert got.index(("", "switchport")) < got.index(("", "description uplink"))


def test_routed_port_ip_change_is_a_plain_overwrite():
    a, b = port(1, ROUTED), port(1, ROUTED.replace("10.1.1.1", "10.1.1.2"))
    assert cmds(a, b) == x("interface FastEthernet0/1 | ip address 10.1.1.2 255.255.255.0")


# --- trunks --------------------------------------------------------------------

def test_trunk_encapsulation_before_trunk_mode():
    got = cmds(BASE, port(1, " switchport trunk encapsulation dot1q\n switchport mode trunk\n"))
    assert got == x("interface FastEthernet0/1 | switchport trunk encapsulation dot1q",
                    "interface FastEthernet0/1 | switchport mode trunk")


def test_trunk_to_access_changes_mode_before_removing_encapsulation():
    a = port(1, " switchport trunk encapsulation dot1q\n switchport mode trunk\n")
    assert cmds(a, port(1, ACCESS)) == x(
        "interface FastEthernet0/1 | switchport mode access",
        "interface FastEthernet0/1 | no switchport trunk encapsulation",
        "interface FastEthernet0/1 | switchport access vlan 10",
    )


def test_wrapped_allowed_vlan_list_is_retyped_whole():
    a = port(1, " switchport trunk encapsulation dot1q\n switchport trunk allowed vlan 10,20\n switchport mode trunk\n")
    b = port(1, " switchport trunk encapsulation dot1q\n switchport trunk allowed vlan 10,20\n"
             " switchport trunk allowed vlan add 30\n switchport mode trunk\n")
    assert cmds(a, b) == x("interface FastEthernet0/1 | switchport trunk allowed vlan 10,20",
                           "interface FastEthernet0/1 | switchport trunk allowed vlan add 30")
    assert cmds(b, a) == x("interface FastEthernet0/1 | switchport trunk allowed vlan 10,20")


def test_native_vlan_removed_by_key():
    a = port(1, " switchport trunk native vlan 99\n")
    assert cmds(a, BASE) == x("interface FastEthernet0/1 | no switchport trunk native vlan")


def test_plain_access_vlan_change_is_unchanged_from_0_2():
    a, b = port(1, ACCESS.replace("10", "20")), port(1, ACCESS)
    assert cmds(a, b) == x("interface FastEthernet0/1 | switchport access vlan 10")


# --- port-channels -------------------------------------------------------------

def test_port_channel_is_created_before_members_join():
    target = sub("interface FastEthernet0/1\n", "interface Port-channel1\n switchport trunk encapsulation dot1q\n"
                 " switchport mode trunk\n!\ninterface FastEthernet0/1\n")
    target = port(4, " switchport trunk encapsulation dot1q\n switchport mode trunk\n channel-group 1 mode active\n",
                  target)
    assert cmds(BASE, target) == x(
        "interface FastEthernet0/4 | switchport trunk encapsulation dot1q",
        "interface FastEthernet0/4 | switchport mode trunk",
        "interface Port-channel1 | switchport trunk encapsulation dot1q | switchport mode trunk",
        "interface FastEthernet0/4 | channel-group 1 mode active",
    )
    assert cmds(target, BASE) == x(
        "interface FastEthernet0/4 | no channel-group",
        "interface FastEthernet0/4 | no switchport mode",
        "interface FastEthernet0/4 | no switchport trunk encapsulation",
        "no interface Port-channel1",
    )


PC = (CORPUS / "pt-9.0.0/s15-mls-portchannel.running-config.txt").read_text()
PO1 = "interface Port-channel1\n switchport trunk encapsulation dot1q\n switchport mode trunk\n"


def test_port_channel_change_is_copied_so_members_are_fixed_after_it():
    # S15: settings typed on Port-channel1 are copied to Fa0/4 and Fa0/5; a member
    # can then differ (Fa0/4 is access in the real capture).
    po_access = sub(PO1, PO1.replace("mode trunk", "mode access"), PC)
    po_access = po_access.replace(" switchport mode trunk\n channel-group", " switchport mode access\n channel-group")
    assert cmds(po_access, PC) == x(
        "interface Port-channel1 | switchport mode trunk",
        "interface FastEthernet0/4 | switchport mode access",
    )


def test_member_keeps_its_own_value_when_the_port_channel_gets_a_new_one():
    target = sub(PO1, PO1.replace(" switchport mode trunk", " switchport trunk native vlan 99\n switchport mode trunk"), PC)
    target = target.replace(" switchport mode trunk\n channel-group", " switchport trunk native vlan 99\n"
                            " switchport mode trunk\n channel-group")
    assert cmds(PC, target) == x(
        "interface Port-channel1 | switchport trunk native vlan 99",
        "interface FastEthernet0/4 | no switchport trunk native vlan",
    )


def test_changed_channel_group_leaves_first():
    a = port(1, " channel-group 1 mode active\n", sub("interface FastEthernet0/1\n", "interface Port-channel1\n!\ninterface FastEthernet0/1\n"))
    b = port(1, " channel-group 2 mode on\n", sub("interface FastEthernet0/1\n", "interface Port-channel2\n!\ninterface FastEthernet0/1\n"))
    assert cmds(a, b) == x(
        "interface FastEthernet0/1 | no channel-group",
        "no interface Port-channel1",
        "interface Port-channel2",
        "interface FastEthernet0/1 | channel-group 2 mode on",
    )


# --- spanning-tree, VTP, static routes -----------------------------------------

def test_stp_priority_is_one_value_per_vlan():
    assert cmds(sub("4096", "8192", L3), L3) == x("spanning-tree vlan 10 priority 4096")


def test_stp_mode_is_overwritten():
    assert cmds(sub("spanning-tree mode pvst", "spanning-tree mode rapid-pvst"), BASE) == x("spanning-tree mode pvst")


def test_vtp_mode_and_domain_are_overwritten_never_negated():
    a = sub("hostname Switch\n", "hostname Switch\nvtp domain LAB\nvtp mode client\n")
    b = sub("hostname Switch\n", "hostname Switch\nvtp domain CORE\nvtp mode transparent\n")
    assert cmds(a, b) == x("vtp mode transparent", "vtp domain CORE")
    assert cmds(a, BASE) == []          # can't tell what VTP state "absent" means


def test_vlan_changes_happen_before_becoming_a_vtp_client():
    a = sub("hostname Switch\n", "hostname Switch\nvtp mode server\n")
    b = sub("hostname Switch\n", "hostname Switch\nvtp mode client\n")
    got = cmds(a, b, current_vlans=V1_10, target_vlans=[VlanEntry(1, "default"), VlanEntry(20, "X")])
    assert got == x("no vlan 10", "vlan 20 | name X", "vtp mode client")


def test_vtp_transparent_vlan_blocks_are_planned_once():
    a = sub("hostname Switch\n", "hostname Switch\nvtp mode transparent\n!\nvlan 10\n name STAFF\n")
    b = sub("hostname Switch\n", "hostname Switch\nvtp mode transparent\n!\nvlan 10\n name GUEST\n")
    assert cmds(a, b, current_vlans=V1_10, target_vlans=[VlanEntry(1, "default"), VlanEntry(10, "GUEST")]) == \
        x("vlan 10 | name GUEST")


def test_static_route_on_a_multilayer_switch():
    a = sub("ip classless\n", "ip classless\nip route 0.0.0.0 0.0.0.0 10.20.20.9\n", L3)
    b = sub("ip classless\n", "ip classless\nip route 0.0.0.0 0.0.0.0 10.20.20.2\n", L3)
    assert cmds(a, b) == x("no ip route 0.0.0.0 0.0.0.0 10.20.20.9", "ip route 0.0.0.0 0.0.0.0 10.20.20.2")


# --- the synthetic full capture (replace with a real one) ----------------------

def test_synthetic_full_to_base():
    assert cmds(FULL, BASE, current_vlans=FULL_VLANS, target_vlans=BASE_VLANS) == x(
        "interface FastEthernet0/4 | no channel-group",
        "interface FastEthernet0/5 | no channel-group",
        "interface FastEthernet0/6 | no channel-group",
        "interface FastEthernet0/1 | no switchport access vlan",
        "interface FastEthernet0/1 | no switchport mode",
        "interface FastEthernet0/2 | no ip address",
        "interface FastEthernet0/2 | switchport",
        "interface FastEthernet0/3 | no switchport mode",
        "interface FastEthernet0/3 | no switchport trunk encapsulation",
        "interface FastEthernet0/4 | no switchport trunk native vlan",
        "interface FastEthernet0/4 | no switchport mode",
        "interface FastEthernet0/4 | no switchport trunk encapsulation",
        "interface FastEthernet0/4 | no switchport trunk allowed vlan",
        "interface FastEthernet0/5 | no switchport trunk native vlan",
        "interface FastEthernet0/5 | no switchport mode",
        "interface FastEthernet0/5 | no switchport trunk encapsulation",
        "interface FastEthernet0/5 | no switchport trunk allowed vlan",
        "interface FastEthernet0/6 | switchport",
        "interface FastEthernet0/7 | no description",
        "interface FastEthernet0/7 | no switchport access vlan",
        "interface FastEthernet0/7 | no switchport mode",
        "interface FastEthernet0/7 | no shutdown",
        "no interface Port-channel1",
        "no interface Port-channel2",
        "no interface Vlan10",
        "no interface Vlan20",
        "no router ospf 1",
        "no spanning-tree vlan 10 priority",
        "no spanning-tree vlan 20 priority",
        "no ip route 0.0.0.0 0.0.0.0 10.20.20.2",
        "no vlan 10",
        "no vlan 20",
        "no vlan 99",
        "hostname Switch",
        "no ip routing",
    )


def test_synthetic_base_to_full():
    assert cmds(BASE, FULL, current_vlans=BASE_VLANS, target_vlans=FULL_VLANS) == x(
        "ip routing",
        "interface FastEthernet0/2 | no switchport",
        "interface FastEthernet0/3 | switchport trunk encapsulation dot1q",
        "interface FastEthernet0/3 | switchport mode trunk",
        "interface FastEthernet0/4 | switchport trunk encapsulation dot1q",
        "interface FastEthernet0/4 | switchport mode trunk",
        "interface FastEthernet0/5 | switchport trunk encapsulation dot1q",
        "interface FastEthernet0/5 | switchport mode trunk",
        "interface FastEthernet0/6 | no switchport",
        "interface Port-channel1 | switchport trunk encapsulation dot1q | switchport mode trunk | switchport trunk native vlan 99 | switchport trunk allowed vlan 10,20,99",
        "interface Port-channel2 | no switchport | ip address 10.30.30.1 255.255.255.252",
        "router ospf 1 | log-adjacency-changes | network 10.10.10.0 0.0.0.255 area 0 | network 10.30.30.0 0.0.0.3 area 0",
        "hostname MLS1",
        "spanning-tree vlan 10 priority 4096",
        "spanning-tree vlan 20 priority 8192",
        "ip route 0.0.0.0 0.0.0.0 10.20.20.2",
        "vlan 10 | name STAFF",
        "vlan 20 | name GUEST",
        "vlan 99 | name NATIVE",
        "interface Vlan10 | ip address 10.10.10.1 255.255.255.0 | no shutdown",
        "interface Vlan20 | ip address 10.20.0.1 255.255.255.0 | shutdown",
        "interface FastEthernet0/1 | switchport access vlan 10",
        "interface FastEthernet0/1 | switchport mode access",
        "interface FastEthernet0/2 | ip address 10.20.20.1 255.255.255.252",
        "interface FastEthernet0/2 | duplex auto",
        "interface FastEthernet0/2 | speed auto",
        "interface FastEthernet0/4 | switchport trunk allowed vlan 10,20,99",
        "interface FastEthernet0/4 | switchport trunk native vlan 99",
        "interface FastEthernet0/5 | switchport trunk allowed vlan 10,20,99",
        "interface FastEthernet0/5 | switchport trunk native vlan 99",
        "interface FastEthernet0/6 | duplex auto",
        "interface FastEthernet0/6 | speed auto",
        "interface FastEthernet0/7 | description to PC lab",
        "interface FastEthernet0/7 | switchport access vlan 20",
        "interface FastEthernet0/7 | switchport mode access",
        "interface FastEthernet0/7 | shutdown",
        "interface FastEthernet0/4 | channel-group 1 mode active",
        "interface FastEthernet0/5 | channel-group 1 mode active",
        "interface FastEthernet0/6 | channel-group 2 mode on",
    )


# --- safety --------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["do reload", "end", "write memory", "copy running-config startup-config"])
def test_dangerous_lines_are_refused_in_a_mode_change(bad):
    with pytest.raises(UnsafePlanError):
        plan(port(1, ROUTED), port(1, ACCESS + f" {bad}\n"))


@pytest.mark.parametrize("bad", ["reload", "erase startup-config", "do write"])
def test_dangerous_lines_are_refused_in_a_new_svi_or_port_channel(bad):
    svi = sub("interface Vlan1\n", f"interface Vlan20\n {bad}\n!\ninterface Vlan1\n")
    po = sub("interface FastEthernet0/1\n", f"interface Port-channel3\n switchport mode access\n {bad}\n!\n"
             "interface FastEthernet0/1\n")
    for target in (svi, po):
        with pytest.raises(UnsafePlanError):
            plan(BASE, target)


@pytest.mark.parametrize("bad", ["Do reload", "RELOAD", "Write memory", "ERASE startup-config", "End"])
def test_dangerous_lines_are_refused_in_any_case(bad):
    with pytest.raises(UnsafePlanError):
        plan(BASE, port(1, f" {bad}\n"))
    with pytest.raises(UnsafePlanError):
        plan(BASE, BASE + bad + "\n")


def test_line_breaks_are_refused_outside_banners():
    from ciscopktrewind.rules import ios
    assert ios.is_dangerous("description a\nreload") and ios.is_dangerous("description a\rreload")
    assert not ios.is_dangerous("banner motd #two\nlines#")


def test_typeable_leaves_multilayer_lines_alone():
    for line in ("no switchport", "switchport trunk encapsulation dot1q", "channel-group 1 mode active",
                 "spanning-tree vlan 10 priority 4096", "ip routing"):
        assert typeable(line) == line
