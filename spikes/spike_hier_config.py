"""Spike: does hier_config produce correct undo commands for typical student mistakes?

Offline only: it prints the commands that would take a broken config back to the
known-good one. Whether IOS (and Packet Tracer's IOS) accepts them is checked
separately against a real device.
"""

from hier_config import Platform, WorkflowRemediation, get_hconfig

GOOD = """\
hostname R1
!
ip dhcp excluded-address 192.168.1.1 192.168.1.10
ip dhcp pool LAN1
 network 192.168.1.0 255.255.255.0
 default-router 192.168.1.1
!
interface GigabitEthernet0/0
 description LAN
 ip address 192.168.1.1 255.255.255.0
 ip access-group 101 in
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.0.0.1 255.255.255.252
 no shutdown
!
router ospf 1
 router-id 1.1.1.1
 network 192.168.1.0 0.0.0.255 area 0
 network 10.0.0.0 0.0.0.3 area 0
!
access-list 101 deny tcp any any eq 23
access-list 101 permit ip any any
!
line vty 0 4
 password cisco
 login
!
end
"""

# Each case: (name, broken config text built from GOOD)
CASES = {
    "shutdown wrong port": GOOD.replace(
        " ip address 10.0.0.1 255.255.255.252\n no shutdown",
        " ip address 10.0.0.1 255.255.255.252\n shutdown",
    ),
    "removed OSPF network": GOOD.replace(" network 10.0.0.0 0.0.0.3 area 0\n", ""),
    "wrong wildcard mask": GOOD.replace(
        "network 192.168.1.0 0.0.0.255 area 0", "network 192.168.1.0 255.255.255.0 area 0"
    ),
    "changed interface IP": GOOD.replace(
        "ip address 10.0.0.1 255.255.255.252", "ip address 10.0.0.2 255.255.255.252"
    ),
    "added deny-all ACL line": GOOD.replace(
        "access-list 101 permit ip any any",
        "access-list 101 deny ip any any\naccess-list 101 permit ip any any",
    ),
    "ACL applied wrong direction": GOOD.replace("ip access-group 101 in", "ip access-group 101 out"),
    "removed whole OSPF process": GOOD.replace(
        "router ospf 1\n router-id 1.1.1.1\n network 192.168.1.0 0.0.0.255 area 0\n"
        " network 10.0.0.0 0.0.0.3 area 0\n!\n",
        "",
    ),
    "deleted ACL still applied": GOOD.replace(
        "access-list 101 deny tcp any any eq 23\naccess-list 101 permit ip any any\n", ""
    ),
    "added extra static route": GOOD.replace("line vty 0 4", "ip route 0.0.0.0 0.0.0.0 10.0.0.9\n!\nline vty 0 4"),
}


def undo_commands(broken: str, good: str) -> str:
    running = get_hconfig(Platform.CISCO_IOS, broken)
    target = get_hconfig(Platform.CISCO_IOS, good)
    return WorkflowRemediation(running, target).remediation_config.dump_simple()


if __name__ == "__main__":
    for name, broken in CASES.items():
        print(f"=== {name}")
        print("\n".join(undo_commands(broken, GOOD)) or "(no commands)")
        print()
