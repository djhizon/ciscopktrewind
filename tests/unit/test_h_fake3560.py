"""A test-only fake Catalyst 3560-24PS for package H's round-trip properties.

Not a simulator of IOS (ADR 8): it models only the multilayer features the planner
rules cover. Its behaviour is MEASURED on PT 9.0.0 where spike S15 or the real
captures show it, and its rendering matches those captures exactly (tests below):
  - after `no ip address` + `switchport` a port prints bare (S15);
  - an SVI's MAC belongs to PT: typing `mac-address`/`no mac-address` on it is
    rejected, a re-created SVI gets the same MAC back and prints `no ip address`, up (S15);
  - settings typed on a Port-channel are copied to its members; a member can then be
    changed alone (S15);
  - VTP lines and `vlan` blocks are printed only in transparent mode (S15).
Where nothing was measured it is deliberately strict, so a plan typed in a risky
order is rejected here (assumptions, not facts):
  - `switchport ...` on a routed port and `ip address` on a switchport are refused;
  - `switchport mode trunk` needs dot1q; the encapsulation can't go while trunking;
  - `router ospf` needs `ip routing`; `no ip routing` deletes routers;
  - a port in a channel can't join another without leaving; a Port-channel's L2/L3
    mode can't change while it has members;
  - removing something that isn't there is refused;
  - VLANs can't be changed in VTP client mode.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from ciscopktrewind.normalize import canonical

PHYSICAL = [f"FastEthernet0/{i}" for i in range(1, 25)] + ["GigabitEthernet0/1", "GigabitEthernet0/2"]
VARIED = ["FastEthernet0/1", "FastEthernet0/2", "FastEthernet0/3", "FastEthernet0/4", "GigabitEthernet0/1"]
COPIED = ("access", "encap", "native", "allowed", "mode")


class Rejected(Exception):
    pass


@dataclass
class Port:
    kind: str                      # "phys", "po", "svi"
    l3: bool = False
    description: str | None = None
    ip: str | None = None
    shutdown: bool = False
    access: int | None = None
    encap: bool = False
    native: int | None = None
    allowed: str | None = None
    mode: str | None = None
    channel: tuple[int, str] | None = None


def default_svi_mac(num: int) -> str:
    return f"00d0.d3e8.{0x25f7 + num:04x}"          # Vlan10 -> 00d0.d3e8.2601, as in mls1-3560.l3


@dataclass
class State:
    hostname: str = "Switch"
    vtp_mode: str = "server"
    vtp_domain: str = ""
    ip_routing: bool = False
    stp_mode: str = "pvst"
    stp_prio: dict[str, int] = field(default_factory=dict)
    ports: dict[str, Port] = field(default_factory=dict)
    ospf: dict | None = None       # {"router-id": str|None, "networks": [str]}
    routes: list[str] = field(default_factory=list)
    vlans: dict[int, str] = field(default_factory=dict)
    svi_macs: dict[int, str] = field(default_factory=dict)   # PT's own, fixed per device

    def __post_init__(self):
        for name in PHYSICAL:
            self.ports.setdefault(name, Port("phys"))
        self.ports.setdefault("Vlan1", Port("svi", l3=True, shutdown=True))

    def mac(self, num: int) -> str:
        return self.svi_macs.get(num) or default_svi_mac(num)


def _iface_order(name: str) -> tuple:
    if name.startswith("Port-channel"):
        return (0, int(name[12:]))
    if name.startswith("Vlan"):
        return (2, int(name[4:]))
    return (1, PHYSICAL.index(name))


def render(s: State) -> str:
    out = ["version 12.2(37)SE1", "no service timestamps log datetime msec",
           "no service timestamps debug datetime msec", "no service password-encryption", "!",
           f"hostname {s.hostname}", "!"]
    if s.vtp_mode == "transparent":                 # S15: printed only in transparent mode
        out += [f"vtp domain {s.vtp_domain}", "vtp mode transparent"]
    out.append("no profinet")
    if s.ip_routing:
        out.append("ip routing")
    out += ["!", f"spanning-tree mode {s.stp_mode}"]
    for vl in sorted(s.stp_prio, key=int):
        out.append(f"spanning-tree vlan {vl} priority {s.stp_prio[vl]}")
    if s.vtp_mode == "transparent":
        for num in sorted(s.vlans):
            out += ["!", f"vlan {num}", f" name {s.vlans[num]}"]
    for name in sorted(s.ports, key=_iface_order):
        p = s.ports[name]
        out += ["!", f"interface {name}"]
        if p.kind == "svi" and name != "Vlan1":
            out.append(f" mac-address {s.mac(int(name[4:]))}")
        if p.description:
            out.append(f" description {p.description}")
        if p.kind == "svi" or p.l3:
            if p.kind != "svi":
                out.append(" no switchport")
            out.append(f" ip address {p.ip}" if p.ip else " no ip address")
        else:
            if p.access is not None:
                out.append(f" switchport access vlan {p.access}")
            if p.encap:
                out.append(" switchport trunk encapsulation dot1q")
            if p.native is not None:
                out.append(f" switchport trunk native vlan {p.native}")
            if p.allowed is not None:
                out.append(f" switchport trunk allowed vlan {p.allowed}")
            if p.mode:
                out.append(f" switchport mode {p.mode}")
        if p.shutdown:
            out.append(" shutdown")
        if p.kind == "phys" and p.l3:
            out += [" duplex auto", " speed auto"]
        if p.channel:
            out.append(f" channel-group {p.channel[0]} mode {p.channel[1]}")
    if s.ospf is not None:
        out += ["!", "router ospf 1", " log-adjacency-changes"]
        if s.ospf["router-id"]:
            out.append(f" router-id {s.ospf['router-id']}")
        # Non-overlapping networks and static routes: their order carries no meaning
        # (the planner treats it as cosmetic), so the fake prints them sorted.
        out += [f" network {n}" for n in sorted(s.ospf["networks"])]
    out += ["!", "ip classless"] + sorted(s.routes)
    out += ["!", "ip flow-export version 9", "!", "line con 0", "!", "line aux 0", "!",
            "line vty 0 4", " login", "!", "end", ""]
    return "\n".join(out)


class Fake3560:
    def __init__(self, state: State):
        self.s = copy.deepcopy(state)
        self.ctx: tuple[str, object] = ("global", None)

    def type_all(self, commands) -> None:
        for mode, cmd in commands:
            self.type(mode, cmd)

    def type(self, mode: str, cmd: str) -> None:
        if mode == "global":
            self.ctx = ("global", None)
        kind, obj = self.ctx
        if kind != "global" and cmd == "exit":
            self.ctx = ("global", None)
            return
        if kind == "global":
            self._global(cmd)
        elif kind == "if":
            self._iface(obj, cmd)
        elif kind == "ospf":
            self._ospf(cmd)
        elif kind == "vlan":
            m = re.fullmatch(r"name (\S+)", cmd)
            if not m:
                raise Rejected(cmd)
            self.s.vlans[obj] = m.group(1)
        else:  # pragma: no cover
            raise Rejected(cmd)

    # ------------------------------------------------------------------
    def _global(self, cmd: str) -> None:
        s = self.s
        if m := re.fullmatch(r"interface (\S+)", cmd):
            name = m.group(1)
            if name not in s.ports:
                if name.startswith("Port-channel"):
                    s.ports[name] = Port("po")
                elif re.fullmatch(r"Vlan\d+", name):
                    s.ports[name] = Port("svi", l3=True)        # S15: up, `no ip address`, same MAC
                else:
                    raise Rejected(cmd)
            self.ctx = ("if", name)
        elif m := re.fullmatch(r"no interface (\S+)", cmd):
            name = m.group(1)
            p = s.ports.get(name)
            if p is None or p.kind == "phys" or name == "Vlan1":
                raise Rejected(cmd)
            del s.ports[name]
            if p.kind == "po":
                for q in s.ports.values():
                    if q.channel and q.channel[0] == int(name[12:]):
                        q.channel = None
        elif m := re.fullmatch(r"hostname (\S+)", cmd):
            s.hostname = m.group(1)
        elif cmd == "ip routing":
            s.ip_routing = True
        elif cmd == "no ip routing":
            s.ip_routing = False
            s.ospf = None
        elif cmd == "router ospf 1":
            if not s.ip_routing:
                raise Rejected(cmd + ": IP routing not enabled")
            if s.ospf is None:
                s.ospf = {"router-id": None, "networks": []}
            self.ctx = ("ospf", None)
        elif cmd == "no router ospf 1":
            if s.ospf is None:
                raise Rejected(cmd)
            s.ospf = None
        elif cmd.startswith("ip route "):
            if cmd not in s.routes:
                s.routes.append(cmd)
        elif cmd.startswith("no ip route "):
            if cmd[3:] not in s.routes:
                raise Rejected(cmd)
            s.routes.remove(cmd[3:])
        elif m := re.fullmatch(r"spanning-tree mode (pvst|rapid-pvst)", cmd):
            s.stp_mode = m.group(1)
        elif m := re.fullmatch(r"spanning-tree vlan (\S+) priority (\d+)", cmd):
            s.stp_prio[m.group(1)] = int(m.group(2))
        elif m := re.fullmatch(r"no spanning-tree vlan (\S+) priority", cmd):
            if m.group(1) not in s.stp_prio:
                raise Rejected(cmd)
            del s.stp_prio[m.group(1)]
        elif m := re.fullmatch(r"vtp mode (server|client|transparent)", cmd):
            s.vtp_mode = m.group(1)
        elif m := re.fullmatch(r"vtp domain (\S+)", cmd):
            s.vtp_domain = m.group(1)
        elif m := re.fullmatch(r"vlan (\d+)", cmd):
            if s.vtp_mode == "client":
                raise Rejected(cmd + ": VTP client")
            num = int(m.group(1))
            s.vlans.setdefault(num, f"VLAN{num:04d}")
            self.ctx = ("vlan", num)
        elif m := re.fullmatch(r"no vlan (\d+)", cmd):
            num = int(m.group(1))
            if s.vtp_mode == "client" or num not in s.vlans:
                raise Rejected(cmd)
            del s.vlans[num]
        else:
            raise Rejected(cmd)

    def _ospf(self, cmd: str) -> None:
        o = self.s.ospf
        if cmd == "log-adjacency-changes":
            return
        if m := re.fullmatch(r"router-id (\S+)", cmd):
            o["router-id"] = m.group(1)
        elif cmd == "no router-id":
            if o["router-id"] is None:
                raise Rejected(cmd)
            o["router-id"] = None
        elif cmd.startswith("network "):
            if cmd[8:] not in o["networks"]:
                o["networks"].append(cmd[8:])
        elif cmd.startswith("no network "):
            if cmd[11:] not in o["networks"]:
                raise Rejected(cmd)
            o["networks"].remove(cmd[11:])
        else:
            raise Rejected(cmd)

    def _iface(self, name: str, cmd: str, copied: bool = False) -> None:
        s, p = self.s, self.s.ports[name]
        switchable = p.kind != "svi"
        l2 = switchable and not p.l3

        def need(ok: bool) -> None:
            if not ok and not copied:          # a copy from the Port-channel is never refused
                raise Rejected(f"{name}: {cmd}")

        def copy_to_members(attr: str) -> None:
            if p.kind == "po" and not copied and attr in COPIED:
                for member in self._members(name):
                    self._iface(member, cmd, copied=True)

        if m := re.fullmatch(r"description (.+)", cmd):
            p.description = m.group(1)
        elif cmd == "no description":
            need(p.description is not None)
            p.description = None
        elif cmd == "shutdown":
            p.shutdown = True
        elif cmd == "no shutdown":
            p.shutdown = False
        elif cmd in ("duplex auto", "speed auto"):
            need(p.kind == "phys")
        elif re.fullmatch(r"(no )?mac-address( \S+)?", cmd):
            raise Rejected(f"{name}: {cmd}")      # S15: an SVI's MAC is PT's; not modelled elsewhere
        elif cmd == "no switchport":
            need(switchable)
            if not p.l3:
                need(not (p.kind == "po" and self._members(name)))
                p.l3 = True
                p.access = p.native = p.allowed = p.mode = None
                p.encap = False
                p.ip = None
        elif cmd == "switchport":
            need(switchable)
            if p.l3:
                need(not (p.kind == "po" and self._members(name)))
                p.l3 = False
                p.ip = None
        elif m := re.fullmatch(r"ip address (\S+ \S+)", cmd):
            need(not l2)
            p.ip = m.group(1)
        elif cmd == "no ip address":
            need(not l2 and p.ip is not None)
            p.ip = None
        elif m := re.fullmatch(r"switchport access vlan (\d+)", cmd):
            need(l2)
            p.access = int(m.group(1))
            if s.vtp_mode != "client":
                s.vlans.setdefault(p.access, f"VLAN{p.access:04d}")
            copy_to_members("access")
        elif cmd == "no switchport access vlan":
            need(l2 and p.access is not None)
            p.access = None
            copy_to_members("access")
        elif cmd == "switchport trunk encapsulation dot1q":
            need(l2)
            p.encap = True
            copy_to_members("encap")
        elif cmd == "no switchport trunk encapsulation":
            need(l2 and p.encap and p.mode != "trunk")
            p.encap = False
            copy_to_members("encap")
        elif m := re.fullmatch(r"switchport mode (access|trunk)", cmd):
            need(l2 and (m.group(1) != "trunk" or p.encap))
            p.mode = m.group(1)
            copy_to_members("mode")
        elif cmd == "no switchport mode":
            need(l2 and p.mode is not None)
            p.mode = None
            copy_to_members("mode")
        elif m := re.fullmatch(r"switchport trunk native vlan (\d+)", cmd):
            need(l2)
            p.native = int(m.group(1))
            copy_to_members("native")
        elif cmd == "no switchport trunk native vlan":
            need(l2 and p.native is not None)
            p.native = None
            copy_to_members("native")
        elif m := re.fullmatch(r"switchport trunk allowed vlan (\S+)", cmd):
            need(l2)
            p.allowed = m.group(1)
            copy_to_members("allowed")
        elif cmd == "no switchport trunk allowed vlan":
            need(l2 and p.allowed is not None)
            p.allowed = None
            copy_to_members("allowed")
        elif m := re.fullmatch(r"channel-group (\d+) mode (\S+)", cmd):
            need(switchable)
            want = (int(m.group(1)), m.group(2))
            need(p.channel in (None, want))
            po = s.ports.get(f"Port-channel{want[0]}")
            if po is None:
                s.ports[f"Port-channel{want[0]}"] = Port("po", l3=p.l3)
            else:
                need(po.l3 == p.l3)
            p.channel = want
        elif cmd == "no channel-group":
            need(p.channel is not None)
            p.channel = None
        else:
            raise Rejected(f"{name}: {cmd}")

    def _members(self, po_name: str) -> list[str]:
        num = int(po_name[12:])
        return [n for n, q in self.s.ports.items() if q.channel and q.channel[0] == num]


# --- the fake against real PT captures -----------------------------------------

PT = Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0"


def real(name: str) -> str:
    return canonical((PT / f"{name}.running-config.txt").read_text())


def test_fresh_fake_prints_the_real_base_capture():
    assert canonical(render(State())) == real("mls1-3560.base")


def test_fake_replays_the_l3_capture():
    f = Fake3560(State())
    f.type_all([("global", "ip routing"), ("global", "vlan 10"),
                ("global", "interface Vlan10"), ("", "ip address 10.10.10.1 255.255.255.0"), ("", "no shutdown"),
                ("global", "interface FastEthernet0/2"), ("", "no switchport"),
                ("", "ip address 10.20.20.1 255.255.255.252"),
                ("global", "interface FastEthernet0/3"), ("", "switchport trunk encapsulation dot1q"),
                ("", "switchport mode trunk"),
                ("global", "interface FastEthernet0/4"), ("", "channel-group 1 mode active"),
                ("global", "spanning-tree vlan 10 priority 4096"),
                ("global", "router ospf 1"), ("", "network 10.10.10.0 0.0.0.255 area 0")])
    assert canonical(render(f.s)) == real("mls1-3560.l3")


def test_fake_replays_spike_s15():
    f = Fake3560(State(svi_macs={10: "0090.2bb9.7301"}))
    f.type_all([("global", "interface FastEthernet0/2"), ("", "no switchport"),
                ("", "ip address 10.20.20.1 255.255.255.252"), ("", "no ip address"), ("", "switchport")])
    assert canonical(render(f.s)) == real("s15-mls-routed-back")
    f.type_all([("global", "ip routing"), ("global", "vlan 10"), ("global", "interface Vlan10"),
                ("", "ip address 10.10.10.1 255.255.255.0")])
    for bad in ("mac-address 0011.2233.4455", "no mac-address"):
        with pytest.raises(Rejected):
            f.type("", bad)
    f.type_all([("global", "no interface Vlan10"), ("global", "interface Vlan10")])
    f.type_all([("global", "interface FastEthernet0/3"), ("", "switchport trunk encapsulation dot1q"),
                ("", "switchport mode trunk"), ("", "switchport trunk native vlan 10"),
                ("", "no switchport trunk native vlan"), ("", "no switchport mode"),
                ("", "no switchport trunk encapsulation")])
    f.type_all([("global", "interface FastEthernet0/4"), ("", "channel-group 1 mode active"),
                ("global", "interface FastEthernet0/5"), ("", "channel-group 1 mode active"),
                ("global", "interface Port-channel1"), ("", "switchport trunk encapsulation dot1q"),
                ("", "switchport mode trunk"),
                ("global", "interface FastEthernet0/4"), ("", "switchport mode access")])
    assert canonical(render(f.s)) == real("s15-mls-portchannel")


# --- the fake's assumptions -----------------------------------------------------

def test_fake_refuses_trunk_without_dot1q_and_encap_removal_on_a_trunk():
    f = Fake3560(State())
    with pytest.raises(Rejected):
        f.type_all([("global", "interface FastEthernet0/1"), ("", "switchport mode trunk")])
    f.type_all([("", "switchport trunk encapsulation dot1q"), ("", "switchport mode trunk")])
    with pytest.raises(Rejected):
        f.type("", "no switchport trunk encapsulation")


def test_fake_mode_change_drops_the_other_modes_settings():
    f = Fake3560(State())
    f.type_all([("global", "interface FastEthernet0/1"), ("", "switchport access vlan 10"),
                ("", "no switchport"), ("", "ip address 10.0.0.1 255.255.255.0"), ("", "switchport")])
    p = f.s.ports["FastEthernet0/1"]
    assert (p.l3, p.access, p.ip) == (False, None, None)
    with pytest.raises(Rejected):
        f.type("", "ip address 10.0.0.1 255.255.255.0")


@pytest.mark.parametrize("cmd", ["no description", "no switchport access vlan", "no switchport mode",
                                 "no switchport trunk allowed vlan", "no switchport trunk native vlan",
                                 "no switchport trunk encapsulation", "no channel-group"])
def test_fake_refuses_removing_what_is_not_there(cmd):
    with pytest.raises(Rejected):
        Fake3560(State()).type_all([("global", "interface FastEthernet0/1"), ("", cmd)])


def test_fake_refuses_removing_an_absent_address():
    with pytest.raises(Rejected):
        Fake3560(State()).type_all([("global", "interface FastEthernet0/1"), ("", "no switchport"),
                                    ("", "no ip address")])


def test_fake_needs_ip_routing_for_ospf():
    with pytest.raises(Rejected):
        Fake3560(State()).type("global", "router ospf 1")
