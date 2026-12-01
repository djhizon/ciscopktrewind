"""What IOS config lines mean, as far as undoing them is concerned.

Every rule here exists because a generic text diff gets it wrong. Where a rule
came from a measurement, the comment says which (spike numbers: HANDOFF.md).
"""

from __future__ import annotations

import ipaddress
import re

# ---------------------------------------------------------------------------
# Settings: lines that hold ONE value. A new value overwrites the old one, so a
# restore types the target line and never negates first (negating `ip address`
# before setting it would drop the interface for a moment for no reason).
# Each entry: (parent pattern or None for global lines, line pattern) -> key.
# ---------------------------------------------------------------------------

_SETTINGS: list[tuple[str | None, str, str]] = [
    # anywhere
    (r".*", r"description(\s|$)", "description"),
    # interfaces
    (r"interface ", r"ip address(\s|$)(?!.*\bsecondary\b)", "ip address"),
    (r"interface ", r"ip access-group \S+ in$", "ip access-group in"),
    (r"interface ", r"ip access-group \S+ out$", "ip access-group out"),
    (r"interface ", r"switchport mode(\s|$)", "switchport mode"),
    (r"interface ", r"switchport access vlan(\s|$)", "switchport access vlan"),
    (r"interface ", r"switchport trunk native vlan(\s|$)", "switchport trunk native vlan"),
    (r"interface ", r"speed(\s|$)", "speed"),
    (r"interface ", r"duplex(\s|$)", "duplex"),
    (r"interface ", r"bandwidth(\s|$)", "bandwidth"),
    (r"interface ", r"encapsulation(\s|$)", "encapsulation"),
    (r"interface ", r"ip nat (inside|outside)$", "ip nat side"),
    (r"interface ", r"channel-group(\s|$)", "channel-group"),
    # routing processes
    (r"router ", r"router-id(\s|$)", "router-id"),
    # lines (console, vty)
    (r"line ", r"password(\s|$)", "password"),
    (r"line ", r"login(\s|$)", "login"),
    (r"line ", r"exec-timeout(\s|$)", "exec-timeout"),
    (r"line ", r"transport input(\s|$)", "transport input"),
    # DHCP pools
    (r"ip dhcp pool ", r"network(\s|$)", "network"),
    (r"ip dhcp pool ", r"default-router(\s|$)", "default-router"),
    (r"ip dhcp pool ", r"dns-server(\s|$)", "dns-server"),
    (r"ip dhcp pool ", r"domain-name(\s|$)", "domain-name"),
    # VLAN database entries typed as config
    (r"vlan \d+$", r"name(\s|$)", "name"),
    # global
    (None, r"hostname(\s|$)", "hostname"),
    (None, r"enable secret(\s|$)", "enable secret"),
    (None, r"enable password(\s|$)", "enable password"),
    (None, r"ip domain-name(\s|$)", "ip domain-name"),
    (None, r"ip default-gateway(\s|$)", "ip default-gateway"),
    (None, r"spanning-tree mode(\s|$)", "spanning-tree mode"),
    (None, r"vtp mode(\s|$)", "vtp mode"),
]
_COMPILED = [(None if p is None else re.compile(p), re.compile(l), k) for p, l, k in _SETTINGS]
_BANNER = re.compile(r"^banner (\S+)")

# Settings whose removal is typed as `no <key>`, without the old value.
_NEGATE_BY_KEY = {"description", "password", "ip address", "switchport access vlan",
                  "switchport mode", "exec-timeout", "encapsulation", "channel-group",
                  "router-id", "ip default-gateway", "ip domain-name", "enable secret",
                  "enable password", "name", "default-router", "dns-server", "domain-name"}
# Settings that can't be removed at all, only overwritten.
_NOT_NEGATABLE = {"hostname", "spanning-tree mode", "vtp mode", "speed", "duplex"}


def base(line: str) -> str:
    """The line without a leading `no `: `no shutdown` and `shutdown` are one setting."""
    return line[3:] if line.startswith("no ") else line


def setting_key(parent: str | None, line: str) -> str:
    """Which setting a line sets. Two lines with the same key can't both be true.

    Lines that don't hold a single value (routes, OSPF networks, helper
    addresses) are keyed by their own text, so they only collide with their
    exact `no` form.
    """
    b = base(line)
    m = _BANNER.match(b)
    if parent is None and m:
        return f"banner {m.group(1)}"
    for p_re, l_re, key in _COMPILED:
        if (p_re is None) != (parent is None):
            continue
        if p_re is not None and not p_re.match(parent):
            continue
        if l_re.match(b):
            return key
    return "line:" + b


def negate(parent: str | None, line: str) -> str | None:
    """The command that removes `line`, or None if it can only be overwritten."""
    key = setting_key(parent, line)
    if key.startswith("banner "):
        return "no " + key
    if key in _NOT_NEGATABLE:
        return None
    if line.startswith("no "):
        # Only a plain flag (`no shutdown`, `no ip domain-lookup`) has an obvious
        # opposite. `no ip address` has no value to put back.
        return line[3:] if key.startswith("line:") else None
    if key in _NEGATE_BY_KEY:
        return "no " + key
    return "no " + line


# ---------------------------------------------------------------------------
# Containers: lines that open a sub-mode.
# ---------------------------------------------------------------------------

_CONTAINER = re.compile(
    r"^(interface |router |line |ip dhcp pool |ip access-list |ipv6 access-list |vlan \d+$"
    r"|class-map |policy-map |route-map |key chain |controller )"
)
_VIRTUAL_INTERFACE = re.compile(r"^interface (\S+\.\d+|Loopback\S*|Tunnel\S*|Port-channel\S*|Vlan(?!1$)\d+)$")


def is_container(line: str, has_children: bool) -> bool:
    return has_children or bool(_CONTAINER.match(line))


def is_deletable(container: str) -> bool:
    """Physical interfaces, Vlan1 and console/vty lines can't be deleted, only emptied."""
    if container.startswith("interface "):
        return bool(_VIRTUAL_INTERFACE.match(container))
    return not container.startswith("line ")


# ---------------------------------------------------------------------------
# Order. Most IOS config is a set: the device prints it in its own order. Two
# things are lists, where order is meaning (spike 1: a generic diff broke both).
# ---------------------------------------------------------------------------

_NUMBERED_ACL = re.compile(r"^access-list (\d+) ")
_NAMED_ACL = re.compile(r"^(ip|ipv6) access-list ")
_ROUTING = re.compile(r"^router (ospf|eigrp)\b")
_NETWORK = re.compile(r"^network (\S+) (\S+)( area \S+)?$")


def numbered_acl(line: str) -> str | None:
    """The ACL number for `access-list N ...` lines (global, order matters)."""
    m = _NUMBERED_ACL.match(line)
    return m.group(1) if m else None


def is_ordered_block(container: str) -> bool:
    """Named ACLs: entries are evaluated top to bottom, so any change rebuilds the list."""
    return bool(_NAMED_ACL.match(container))


def network_lines_are_ordered(container: str, target_networks: list[str]) -> bool:
    """OSPF/EIGRP `network` lines: the first match decides, which only matters when
    two ranges overlap. Without overlap their order is cosmetic."""
    if not _ROUTING.match(container):
        return False
    nets = []
    for line in target_networks:
        m = _NETWORK.match(line)
        if not m:
            return True                      # can't read it: keep order, to be safe
        try:
            mask = ipaddress.IPv4Address(int(ipaddress.IPv4Address(m.group(2))) ^ 0xFFFFFFFF)
            nets.append(ipaddress.IPv4Network(f"{m.group(1)}/{mask}", strict=False))
        except ValueError:
            return True                      # non-contiguous wildcard: keep order
    return any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:])


def is_network_line(line: str) -> bool:
    return line.startswith("network ")


# ---------------------------------------------------------------------------
# Safety: a plan only ever contains configuration. Anything that reboots, erases,
# copies files or escapes config mode is refused, whatever the snapshot says.
# ---------------------------------------------------------------------------

_DANGEROUS = re.compile(
    r"^(do|reload|erase|copy|delete|write|format|configure|boot|squeeze|undelete|archive|end|exit-config)\b"
)


def is_dangerous(command: str) -> bool:
    return bool(_DANGEROUS.match(command.strip()))


# ---------------------------------------------------------------------------
# VLANs (spike 3: PT's 2960 keeps them out of running-config).
# ---------------------------------------------------------------------------

DEFAULT_VLANS = frozenset({1, 1002, 1003, 1004, 1005})
