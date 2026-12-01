"""Package H rules as they apply to the real 2960 (SW1) and 2911 (R1) captures.

Bare `no` forms proven on PT 9.0.0 (spike S15): `no switchport trunk native vlan`
(2960 and 3560), `no switchport mode`, `no switchport trunk encapsulation`, and
`no mac-address` / `mac-address X` on a 2911 interface.
"""

from pathlib import Path

from ciscopktrewind.model import VlanEntry
from ciscopktrewind.plan import plan, to_commands

PT = Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0"
SW1 = (PT / "sw1-2960-24tt.running-config.txt").read_text()
R1 = (PT / "r1-2911.running-config.txt").read_text()
ACCESS10 = " switchport access vlan 10\n switchport mode access\n"


def x(*items: str) -> list[tuple[str, str]]:
    out = []
    for item in items:
        head, *rest = item.split(" | ")
        out.append(("global", head))
        out.extend(("", r) for r in rest)
    return out


def cmds(a, b, **kw):
    return to_commands(plan(a, b, **kw))


def fa(n: int, body: str, text: str = SW1) -> str:
    """SW1 with FastEthernet0/n's lines replaced by `body`."""
    head = f"interface FastEthernet0/{n}\n"
    start = text.index(head) + len(head)
    end = text.index("!", start)
    return text[:start] + body + text[end:]


def gi02(body: str) -> str:
    head = "interface GigabitEthernet0/2\n"
    start = R1.index(head) + len(head)
    return R1[:start] + body + R1[start:]


# --- 2960 ----------------------------------------------------------------------

def test_2960_native_vlan_removed_with_the_bare_form():
    assert cmds(fa(3, " switchport trunk native vlan 99\n switchport mode trunk\n"),
                fa(3, " switchport mode trunk\n")) == x("interface FastEthernet0/3 | no switchport trunk native vlan")


def test_2960_native_vlan_changed_is_overwritten():
    assert cmds(fa(3, " switchport trunk native vlan 99\n switchport mode trunk\n"),
                fa(3, " switchport trunk native vlan 5\n switchport mode trunk\n")) == \
        x("interface FastEthernet0/3 | switchport trunk native vlan 5")


def test_2960_allowed_list_changed_is_retyped():
    a = fa(3, " switchport trunk allowed vlan 10,20\n switchport mode trunk\n")
    b = fa(3, " switchport trunk allowed vlan 10,30\n switchport mode trunk\n")
    assert cmds(a, b) == x("interface FastEthernet0/3 | switchport trunk allowed vlan 10,30")
    assert cmds(a, fa(3, " switchport mode trunk\n")) == \
        x("interface FastEthernet0/3 | no switchport trunk allowed vlan")


def test_2960_access_to_trunk_sets_the_mode_in_phase_one():
    # Pinned: a mode change to or from trunk types `switchport mode` before global
    # changes (phase 1), and the port's other settings after them (phase 4).
    a = fa(1, ACCESS10)
    b = fa(1, " switchport trunk native vlan 20\n switchport mode trunk\n")
    got = cmds(a, b, current_vlans=[VlanEntry(1, "default"), VlanEntry(10, "STAFF")],
               target_vlans=[VlanEntry(1, "default"), VlanEntry(10, "STAFF"), VlanEntry(20, "GUEST")])
    assert got == x(
        "interface FastEthernet0/1 | no switchport access vlan",
        "interface FastEthernet0/1 | switchport mode trunk",
        "vlan 20 | name GUEST",
        "interface FastEthernet0/1 | switchport trunk native vlan 20",
    )


def test_2960_trunk_back_to_access():
    assert cmds(fa(1, " switchport mode trunk\n"), SW1) == x(
        "interface FastEthernet0/1 | switchport mode access",
        "interface FastEthernet0/1 | switchport access vlan 10",
    )


def test_2960_trunk_mode_removed_with_the_bare_form():
    assert cmds(fa(3, " switchport mode trunk\n"), SW1) == x("interface FastEthernet0/3 | no switchport mode")


def test_2960_channel_group_changed():
    a = fa(3, " channel-group 1 mode active\n", SW1.replace("interface FastEthernet0/1\n",
                                                           "interface Port-channel1\n!\ninterface FastEthernet0/1\n", 1))
    b = fa(3, " channel-group 2 mode on\n", SW1.replace("interface FastEthernet0/1\n",
                                                       "interface Port-channel2\n!\ninterface FastEthernet0/1\n", 1))
    assert cmds(a, b) == x(
        "interface FastEthernet0/3 | no channel-group",
        "no interface Port-channel1",
        "interface Port-channel2",
        "interface FastEthernet0/3 | channel-group 2 mode on",
    )


def test_2960_access_vlan_change_keeps_the_0_2_plan():
    assert cmds(fa(1, ACCESS10.replace("10", "20")), SW1) == x("interface FastEthernet0/1 | switchport access vlan 10")


# --- 2911 ----------------------------------------------------------------------

def test_2911_mac_address_removed_with_the_bare_form():
    assert cmds(gi02(" mac-address 0011.2233.4456\n"), R1) == x("interface GigabitEthernet0/2 | no mac-address")


def test_2911_mac_address_changed_is_overwritten():
    assert cmds(gi02(" mac-address 0011.2233.4456\n"), gi02(" mac-address 0011.2233.4457\n")) == \
        x("interface GigabitEthernet0/2 | mac-address 0011.2233.4457")
    assert cmds(R1, gi02(" mac-address 0011.2233.4457\n")) == \
        x("interface GigabitEthernet0/2 | mac-address 0011.2233.4457")
