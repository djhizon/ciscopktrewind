"""Package H: plan(A -> B) typed into the fake 3560 gives exactly B, for random
combinations of multilayer features (routed ports, SVIs, trunks, port-channels,
ip routing with OSPF and static routes, spanning-tree, VTP, the VLAN table)."""

from __future__ import annotations

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from ciscopktrewind.model import VlanEntry
from ciscopktrewind.plan import plan, to_commands

from test_h_fake3560 import VARIED, Fake3560, Port, State, render

VLAN_IDS = [10, 20, 30]
NETWORKS = ["10.10.10.0 0.0.0.255 area 0", "10.20.20.0 0.0.0.3 area 0", "172.16.0.0 0.0.255.255 area 1"]
ROUTES = ["ip route 0.0.0.0 0.0.0.0 10.20.20.2", "ip route 192.168.50.0 255.255.255.0 10.10.10.9"]
DESCRIPTIONS = [None, "uplink", "to core"]


def _ip(name: str, data) -> str | None:
    # One subnet per interface: IOS refuses overlapping subnets across interfaces,
    # an ordering problem the planner doesn't claim to solve (see the report).
    idx = (["Vlan1"] + VARIED + [f"Vlan{v}" for v in VLAN_IDS] + ["Port-channel1", "Port-channel2"]).index(name)
    return data.draw(st.sampled_from([None, f"10.{idx}.0.1 255.255.255.0", f"10.{idx}.0.2 255.255.255.0"]))


@st.composite
def states(draw, vtp_modes=("server", "transparent", "client"), vlans=None):
    s = State(svi_macs={10: "0090.2bb9.7301"})
    s.vtp_mode = draw(st.sampled_from(vtp_modes))
    s.vtp_domain = draw(st.sampled_from(["LAB", "CORE"]))
    s.stp_mode = draw(st.sampled_from(["pvst", "rapid-pvst"]))
    for vl in draw(st.sets(st.sampled_from(["1", "10", "20"]))):
        s.stp_prio[vl] = draw(st.sampled_from([4096, 8192]))
    if vlans is not None:
        s.vlans = dict(vlans)
    else:
        for vl in draw(st.sets(st.sampled_from(VLAN_IDS))):
            s.vlans[vl] = draw(st.sampled_from(["STAFF", "GUEST"]))
    s.ip_routing = draw(st.booleans())
    if s.ip_routing and draw(st.booleans()):
        s.ospf = {"router-id": draw(st.sampled_from([None, "1.1.1.1", "2.2.2.2"])),
                  "networks": [n for n in NETWORKS if draw(st.booleans())]}
    s.routes = [r for r in ROUTES if draw(st.booleans())]

    data = st.data()
    d = draw(data)
    groups = {}
    for num in (1, 2):
        if draw(st.booleans()):
            groups[num] = (draw(st.booleans()), draw(st.sampled_from(["active", "passive", "on"])))
            po = Port("po", l3=groups[num][0])
            _fill(po, f"Port-channel{num}", s, d)
            s.ports[f"Port-channel{num}"] = po
    for name in VARIED:
        g = draw(st.sampled_from([None] + sorted(groups)))
        p = Port("phys", l3=groups[g][0] if g else draw(st.booleans()))
        _fill(p, name, s, d)
        if g:
            p.channel = (g, groups[g][1])
        s.ports[name] = p
    for name in ["Vlan1"] + [f"Vlan{v}" for v in VLAN_IDS]:
        if name != "Vlan1" and not draw(st.booleans()):
            continue
        p = Port("svi", l3=True)
        p.ip = _ip(name, d)
        p.shutdown = draw(st.booleans())
        p.description = draw(st.sampled_from(DESCRIPTIONS))
        s.ports[name] = p
    return s


def _fill(p: Port, name: str, s: State, d) -> None:
    p.description = d.draw(st.sampled_from(DESCRIPTIONS))
    p.shutdown = d.draw(st.booleans())
    if p.l3:
        p.ip = _ip(name, d)
        return
    vlans = [None] + sorted(s.vlans)
    p.access = d.draw(st.sampled_from(vlans))
    p.native = d.draw(st.sampled_from([None, 99]))
    p.allowed = d.draw(st.sampled_from([None, "10,20", "1-30"]))
    p.mode = d.draw(st.sampled_from([None, "access", "trunk"]))
    p.encap = p.mode == "trunk" or d.draw(st.booleans())


def vlan_table(s: State) -> list[VlanEntry]:
    return [VlanEntry(1, "default")] + [VlanEntry(n, name) for n, name in sorted(s.vlans.items())]


def reachable(a: State, b: State) -> bool:
    """Pairs a capture can't plan for, by design: without VTP lines (server or client) the
    target's VTP mode is unknown, so leaving transparent mode is never guessed, and a
    client can't change VLANs unless the target shows it leaving client mode."""
    if a.vtp_mode == "transparent" and b.vtp_mode != "transparent":
        return False
    if a.vtp_mode == "client" and b.vtp_mode != "transparent" and (a.vlans != b.vlans or b.vtp_mode != "client"):
        return False
    return True


def round_trip(a: State, b: State) -> Fake3560:
    p = plan(render(a), render(b), vlan_table(a), vlan_table(b))
    dev = Fake3560(a)
    dev.type_all(to_commands(p))
    return dev


PROPS = settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@PROPS
@given(states(), states())
def test_plan_typed_into_the_fake_gives_the_target(a, b):
    assume(reachable(a, b))
    dev = round_trip(a, b)
    assert render(dev.s) == render(b)
    assert vlan_table(dev.s) == vlan_table(b)


@PROPS
@given(states(), states())
def test_after_the_plan_there_is_nothing_left_to_do(a, b):
    assume(reachable(a, b))
    dev = round_trip(a, b)
    assert plan(render(dev.s), render(b), vlan_table(dev.s), vlan_table(b)).steps == ()


@settings(max_examples=100, deadline=None)
@given(states())
def test_no_change_means_no_steps(a):
    assert plan(render(a), render(a), vlan_table(a), vlan_table(a)).steps == ()


@PROPS
@given(states(), states())
def test_plans_never_end_or_write(a, b):
    cmds = [c for _, c in to_commands(plan(render(a), render(b), vlan_table(a), vlan_table(b)))]
    assert not any(c in ("end", "write memory") or c.startswith(("do ", "write")) for c in cmds)


@PROPS
@given(st.data())
def test_vtp_client_without_vtp_lines(data):
    """A VTP client prints no VTP lines and can't change VLANs: a plan between two
    client states types no VTP or VLAN command and still reaches the target."""
    a = data.draw(states(vtp_modes=("client",)))
    b = data.draw(states(vtp_modes=("client",), vlans=a.vlans))
    assert "vtp" not in render(a)
    p = plan(render(a), render(b), vlan_table(a), vlan_table(b))
    assert not any(s.line.startswith(("vtp ", "vlan ", "no vlan ")) for s in p.steps)
    dev = Fake3560(a)
    dev.type_all(to_commands(p))
    assert render(dev.s) == render(b)
