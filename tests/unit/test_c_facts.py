"""Package C: the pure facts engine (diff, describe, inverse, to_ops, verify, redact)."""

import json

from hypothesis import given, settings
from hypothesis import strategies as st

from ciscopktrewind.facts import (
    REDACTED, FactChange, canonical_ipv6_addrs, describe, diff, escape_name, inverse, redact,
    spec_for, to_ops, verify, volatile_keys,
)

P = "port.FastEthernet0"


def facts(d: dict) -> tuple:
    return tuple(sorted(d.items()))


# --- volatile ----------------------------------------------------------------------------

def test_volatile_keys_follow_dhcp():
    f = facts({f"{P}.dhcp": True, f"{P}.ip": "192.168.1.23", "port.Wireless0.dhcp": False})
    assert volatile_keys(f) == {f"{P}.ip", f"{P}.mask", "host.gateway", "host.dns"}
    assert volatile_keys(facts({f"{P}.dhcp": False})) == frozenset()
    assert volatile_keys(facts({f"{P}.dhcp": "true"})) == frozenset()   # types matter


# --- diff --------------------------------------------------------------------------------

STATIC = {f"{P}.dhcp": False, f"{P}.ip": "10.0.0.5", f"{P}.mask": "255.0.0.0",
          "host.gateway": "10.0.0.1", "host.dns": "10.0.0.53"}
LEASED = {f"{P}.dhcp": True, f"{P}.ip": "192.168.1.23", f"{P}.mask": "255.255.255.0",
          "host.gateway": "192.168.1.1", "host.dns": "192.168.1.2"}


def test_dhcp_turned_on_reports_the_flag_and_keeps_the_static_values():
    ch = diff(facts(STATIC), facts(LEASED))
    assert ch == (FactChange(f"{P}.dhcp", False, True),
                  FactChange(f"{P}.ip", "10.0.0.5", None), FactChange(f"{P}.mask", "255.0.0.0", None),
                  FactChange("host.gateway", "10.0.0.1", None), FactChange("host.dns", "10.0.0.53", None))
    assert describe(ch) == "FastEthernet0 DHCP off -> on"           # the static values are not "removed"
    # redo: only the flag is applied; the leased values are not checked
    (op,) = to_ops("k", "PC1", "S", ch, facts(STATIC))
    assert op.kind == "set_facts" and op.args["facts"] == [[f"{P}.dhcp", True]]
    assert verify(ch, facts(LEASED)) == ()


def test_static_to_dhcp_and_undo_restores_the_exact_static_values():
    inv, cannot = inverse(diff(facts(STATIC), facts(LEASED)))
    assert cannot == ()
    assert [(c.key, c.after) for c in inv] == [
        (f"{P}.dhcp", False), (f"{P}.ip", "10.0.0.5"), (f"{P}.mask", "255.0.0.0"),
        ("host.gateway", "10.0.0.1"), ("host.dns", "10.0.0.53")]         # DHCP off first
    (op,) = to_ops("k", "PC1", "S", inv, facts(LEASED))
    assert op.args["facts"] == [[c.key, c.after] for c in inv]
    assert dict(op.guard.expect) == LEASED
    assert verify(inv, facts(STATIC)) == ()
    assert verify(inv, facts({**STATIC, "host.dns": "192.168.1.2"})) == ("host.dns",)


def test_host_values_stay_volatile_while_another_port_has_dhcp():
    w = "port.Wireless0"
    a = facts({**STATIC, f"{w}.dhcp": True})
    b = facts({**LEASED, f"{w}.dhcp": True})
    assert [(c.key, c.after) for c in diff(a, b)] == [
        (f"{P}.dhcp", True), (f"{P}.ip", None), (f"{P}.mask", None)]   # no gateway/dns: leased before too


def test_dhcp_turned_off_with_a_static_ip():
    a = facts({f"{P}.dhcp": True, f"{P}.ip": "192.168.1.23", f"{P}.mask": "255.255.255.0"})
    b = facts({f"{P}.dhcp": False, f"{P}.ip": "10.9.9.9", f"{P}.mask": "255.255.255.0"})
    ch = diff(a, b)
    assert [c.key for c in ch] == [f"{P}.dhcp", f"{P}.ip"]          # DHCP off first, then the IP
    ops = to_ops("PC-PT:S1", "PC1", "S1", ch, b)
    assert ops[0].args["facts"] == [[f"{P}.dhcp", False], [f"{P}.ip", "10.9.9.9"]]
    inv, cannot = inverse(ch)
    # undo turns DHCP back on; the leased address is not typed back as a static one
    assert cannot == () and [(c.key, c.after) for c in inv] == [(f"{P}.dhcp", True), (f"{P}.ip", None)]
    (op,) = to_ops("k", "PC1", "S", inv, b)
    assert op.args["facts"] == [[f"{P}.dhcp", True]]
    assert describe(inv) == "FastEthernet0 DHCP off -> on"
    # undoing that undo puts the static IP back
    again, _ = inverse(inv)
    assert [(c.key, c.after) for c in again] == [(f"{P}.dhcp", False), (f"{P}.ip", "10.9.9.9")]


def test_pool_fields_in_phase_order():
    pool = "svc.dhcp.FastEthernet0.pool.serverPool"
    a = facts({f"{pool}.start": "192.168.1.10", f"{pool}.max": 100, f"{P}.ip": "1.1.1.1",
               "svc.dhcp.FastEthernet0.enabled": False})
    b = facts({f"{pool}.start": "192.168.1.100", f"{pool}.max": 50, f"{P}.ip": "1.1.1.2",
               "svc.dhcp.FastEthernet0.enabled": True})
    assert [c.key for c in diff(a, b)] == [f"{P}.ip", "svc.dhcp.FastEthernet0.enabled",
                                           f"{pool}.max", f"{pool}.start"]   # diff: (phase, key)
    applied = [f"{P}.ip", "svc.dhcp.FastEthernet0.enabled", f"{pool}.start", f"{pool}.max"]  # start first
    (op,) = to_ops("k", "SRV1", "S", diff(a, b), a)
    assert [k for k, _ in op.args["facts"]] == applied
    inv, _ = inverse(diff(a, b))
    assert [c.key for c in inv] == applied                          # undo keeps setter order too


POOL_X = "svc.dhcp.Fa0.pool.X"
POOL_Y = "svc.dhcp.Fa0.pool.Y"


def pool(prefix, **f):
    return {f"{prefix}.{k}": v for k, v in f.items()}


def test_pool_rename_removes_the_old_pool_then_sets_the_new_one():
    x = pool(POOL_X, network="192.168.1.0", mask="255.255.255.0", start="192.168.1.10", max=50)
    y = pool(POOL_Y, network="192.168.1.0", mask="255.255.255.0", start="192.168.1.10", max=50)
    for a, b in ((x, y), (y, x)):
        ops = to_ops("k", "SRV1", "S", diff(facts(a), facts(b)), facts(a))
        assert [op.kind for op in ops] == ["remove_facts", "set_facts"]
        old, new = (POOL_X, POOL_Y) if a is x else (POOL_Y, POOL_X)
        assert all(k.startswith(old) for k in ops[0].args["keys"])
        assert [k.rsplit(".", 1)[1] for k, _ in ops[1].args["facts"]] == ["network", "mask", "start", "max"]
        assert all(v is None for _, v in ops[1].guard.expect)       # holds after the old pool is gone
        assert apply_ops(a, ops) == b


def test_two_pools_one_edited_one_partly_removed():
    a = {**pool(POOL_X, start="10.0.0.10", max=5, network="10.0.0.0"), **pool(POOL_Y, start="10.1.0.10", max=9)}
    b = {**pool(POOL_X, start="10.0.0.20", max=5, network="10.0.0.0"), **pool(POOL_Y, start="10.1.0.10")}
    ops = to_ops("k", "SRV1", "S", diff(facts(a), facts(b)), facts(a))
    assert [op.kind for op in ops] == ["remove_facts", "set_facts"]
    assert ops[0].args["keys"] == [f"{POOL_Y}.start", f"{POOL_Y}.max"]   # Y is removed whole...
    assert ops[1].args["facts"] == [[f"{POOL_X}.start", "10.0.0.20"],   # ...and set again, one Op
                                    [f"{POOL_Y}.start", "10.1.0.10"]]
    assert apply_ops(a, ops) == b
    inv, _ = inverse(diff(facts(a), facts(b)))
    assert apply_ops(b, to_ops("k", "SRV1", "S", inv, facts(b))) == a


# --- IPv6 ---------------------------------------------------------------------------------

V6 = canonical_ipv6_addrs([{"address": "2001:DB8::9", "prefix": 64, "type": 0}])
NO_V6 = canonical_ipv6_addrs([])


def test_ipv6_addresses_go_before_ipv6_is_turned_off():
    a = facts({f"{P}.ipv6": False, f"{P}.ipv6_addrs": NO_V6})
    b = facts({f"{P}.ipv6": True, f"{P}.ipv6_addrs": V6})
    forward = diff(a, b)
    assert [c.key for c in forward] == [f"{P}.ipv6", f"{P}.ipv6_addrs"]        # on, then addresses
    inv, _ = inverse(forward)
    assert [(c.key, c.after) for c in inv] == [(f"{P}.ipv6_addrs", NO_V6), (f"{P}.ipv6", False)]
    (op,) = to_ops("k", "PC1", "S", inv, b)
    assert op.args["facts"] == [[f"{P}.ipv6_addrs", NO_V6], [f"{P}.ipv6", False]]
    (op,) = to_ops("k", "PC1", "S", forward, a)
    assert op.args["facts"] == [[f"{P}.ipv6", True], [f"{P}.ipv6_addrs", V6]]


def test_ipv6_autoconfig_addresses_are_volatile_and_static_ones_come_back():
    static = facts({f"{P}.ipv6": True, f"{P}.ipv6_auto": False, f"{P}.ipv6_addrs": V6})
    auto = facts({f"{P}.ipv6": True, f"{P}.ipv6_auto": True, f"{P}.ipv6_addrs": NO_V6})
    assert volatile_keys(auto) == {f"{P}.ipv6_addrs"}
    ch = diff(static, auto)
    assert describe(ch) == "FastEthernet0 IPv6 auto-config off -> on"
    (op,) = to_ops("k", "PC1", "S", ch, static)
    assert op.args["facts"] == [[f"{P}.ipv6_auto", True]]
    inv, _ = inverse(ch)
    assert [(c.key, c.after) for c in inv] == [(f"{P}.ipv6_auto", False), (f"{P}.ipv6_addrs", V6)]
    assert verify(inv, static) == ()
    # and an autoconfigured address changing on its own is not a change
    assert diff(auto, facts({**dict(auto), f"{P}.ipv6_addrs": V6})) == ()


def test_unread_prefix_and_unknown_key_are_skipped():
    a = facts({"svc.ftp.enabled": True, "host.power": True, "foo.bar": 1})
    b = facts({"svc.ftp.enabled": False, "host.power": False, "foo.bar": 2})
    assert diff(a, b, unread=("svc.",)) == (FactChange("host.power", True, False),)
    assert [c.key for c in diff(a, b)] == ["host.power", "svc.ftp.enabled"]


def test_values_compare_exactly():
    assert diff(facts({"host.power": True}), facts({"host.power": "true"})) != ()
    assert diff(facts({f"{P}.mtu": 1}), facts({f"{P}.mtu": True})) != ()
    assert diff(facts({f"{P}.mtu": 1500}), facts({f"{P}.mtu": 1500})) == ()


def test_ipv6_addrs_are_canonical():
    one = json.dumps([{"address": "2001:db8::9", "prefix": 64, "type": 0},
                      {"address": "2001:DB8::1", "prefix": 64, "type": 0}])
    two = canonical_ipv6_addrs([{"type": 0, "prefix": 64, "address": "2001:DB8::1"},
                                {"address": "2001:DB8::9", "prefix": 64, "type": 0}])
    assert two == canonical_ipv6_addrs(one)
    assert json.loads(two)[0]["address"] == "2001:DB8::1"
    assert diff(facts({f"{P}.ipv6_addrs": one}), facts({f"{P}.ipv6_addrs": two})) == ()
    assert verify((FactChange(f"{P}.ipv6_addrs", None, two),), facts({f"{P}.ipv6_addrs": one})) == ()


def test_port_names_with_dots():
    port = escape_name("GigabitEthernet0/0.10")
    assert port == "GigabitEthernet0/0%2E10"
    key = f"port.{port}.ip"
    ch = diff(facts({key: "1.1.1.1"}), facts({key: "2.2.2.2"}))
    assert describe(ch) == "GigabitEthernet0/0.10 IP address 1.1.1.1 -> 2.2.2.2"
    rec = f"svc.dns.a.{escape_name('www.lab.test')}"
    assert describe(diff((), facts({rec: "192.168.1.10"}))) == "DNS record www.lab.test added"


# --- services ----------------------------------------------------------------------------

def test_removed_ftp_user_is_re_added_with_password_and_perm():
    a = facts({"svc.ftp.user.bob.password": "s3cret", "svc.ftp.user.bob.perm": "RWDNL", "svc.ftp.enabled": True})
    b = facts({"svc.ftp.enabled": True})
    ch = diff(a, b)
    assert [(c.key, c.after) for c in ch] == [("svc.ftp.user.bob.password", None), ("svc.ftp.user.bob.perm", None)]
    inv, cannot = inverse(ch)
    assert cannot == ()
    assert [(c.key, c.after) for c in inv] == [("svc.ftp.user.bob.password", "s3cret"),
                                               ("svc.ftp.user.bob.perm", "RWDNL")]
    (op,) = to_ops("k", "SRV1", "SER1", inv, b)
    assert op.kind == "set_facts"
    assert op.args["facts"] == [["svc.ftp.user.bob.password", "s3cret"], ["svc.ftp.user.bob.perm", "RWDNL"]]
    assert "s3cret" not in repr(op)
    (rm,) = to_ops("k", "SRV1", "SER1", ch, a)
    assert rm.kind == "remove_facts" and rm.args == {"keys": ["svc.ftp.user.bob.password", "svc.ftp.user.bob.perm"]}
    assert dict(rm.guard.expect) == {"svc.ftp.user.bob.perm": "RWDNL", "svc.ftp.user.bob.password": "s3cret"}
    assert "s3cret" not in repr(rm)                                  # Guard.expect is hidden from repr
    assert op.guard.expect == (("svc.ftp.user.bob.password", None), ("svc.ftp.user.bob.perm", None))


def test_added_email_account_cannot_be_undone():
    ch = diff(facts({"svc.email.domain": "lab.test"}),
              facts({"svc.email.domain": "lab.test", "svc.email.account.amy": "pw1"}))
    inv, cannot = inverse(ch)
    assert inv == () and cannot == ("svc.email.account.amy",)
    assert describe(ch) == "email account amy added"
    # a removed one (if PT ever did it) can be re-added
    inv, cannot = inverse((FactChange("svc.email.account.amy", "pw1", None),))
    assert cannot == () and inv == (FactChange("svc.email.account.amy", None, "pw1"),)
    # a changed password has no setter
    assert inverse((FactChange("svc.email.account.amy", "pw1", "pw2"),)) == ((), ("svc.email.account.amy",))


def test_page_edited_vs_added():
    key = f"svc.http.page.{escape_name('index.html')}"
    edited = diff(facts({key: "<html>old</html>"}), facts({key: "<html>new secret page</html>"}))
    assert describe(edited) == "web page index.html changed"
    added = diff((), facts({key: "<html>hi</html>"}))
    assert describe(added) == "web page index.html added"
    removed = diff(facts({key: "<html>hi</html>"}), ())
    assert describe(removed) == "web page index.html removed"
    # S14: PT can edit an existing page but can't create or delete one
    assert inverse(edited) == ((FactChange(key, "<html>new secret page</html>", "<html>old</html>"),), ())
    assert inverse(added) == ((), (key,))
    assert inverse(removed) == ((), (key,))
    (op,) = to_ops("k", "SRV1", "S", inverse(edited)[0], facts({key: "<html>new secret page</html>"}))
    assert op.kind == "set_facts" and op.guard.expect == ((key, "<html>new secret page</html>"),)


# --- describe / redact / repr -----------------------------------------------------------

def test_describe_forms():
    assert describe(diff(facts({f"{P}.ip": "192.168.1.50", "host.gateway": "a", "host.dns": "b"}),
                         facts({f"{P}.ip": "10.9.9.9", "host.gateway": "c", "host.dns": "d"}))) == \
        "FastEthernet0 IP address 192.168.1.50 -> 10.9.9.9 (+2 more)"
    assert describe(diff(facts({"host.power": True}), facts({"host.power": False}))) == "power on -> off"
    assert describe(()) == "no settings changed"
    long = diff(facts({"svc.email.domain": "a" * 200}), facts({"svc.email.domain": "b" * 200}))
    assert len(describe(long)) <= 100
    pool = escape_name("p" * 150)
    many = tuple(FactChange(f"svc.dhcp.Fa0.pool.{pool}.start", "1", str(i)) for i in range(3))
    line = describe(many)
    assert len(line) <= 100 and line.endswith("(+2 more)")


def test_secrets_never_in_describe_or_repr():
    secret = "hunter2-SECRET"
    a = facts({"svc.ftp.user.bob.password": "old-" + secret, "svc.ntp.md5": "k-" + secret,
               "svc.email.account.amy": "e-" + secret})
    b = facts({"svc.ftp.user.bob.password": "new-" + secret, "svc.ntp.md5": "k2-" + secret,
               "svc.email.account.amy": "e2-" + secret})
    ch = diff(a, b)
    assert len(ch) == 3
    for i in range(len(ch)):
        assert secret not in describe(ch[i:])
    assert describe(ch) == "FTP user bob password changed (+2 more)"
    assert describe(ch[2:]) == "NTP key changed"
    assert secret not in repr(ch)
    inv, _ = inverse(ch)
    assert secret not in repr(inv)
    for op in to_ops("k", "SRV1", "S", inv, b):
        assert secret not in repr(op)
    assert secret not in repr(redact(a))
    assert dict(redact(a + (("svc.ftp.user.bob.perm", "RL"),)))["svc.ftp.user.bob.perm"] == "RL"
    assert set(dict(redact(a)).values()) == {REDACTED}
    assert "RWDNL" in repr(FactChange("svc.ftp.user.bob.perm", None, "RWDNL"))


# --- to_ops / verify ---------------------------------------------------------------------

def test_to_ops_guards_and_ids():
    a = facts({"host.power": True, "svc.dns.a.x": "1.1.1.1", "svc.dns.cname.x": "y"})
    b = facts({"host.power": False, "svc.dns.cname.x": "z", "svc.dns.a.w": "2.2.2.2"})
    ch = diff(a, b)
    ops = to_ops("PC-PT:S1", "SRV1", "S1", ch, a)
    assert [op.kind for op in ops] == ["set_facts", "remove_facts", "set_facts"]
    assert ops[0].args["facts"] == [["host.power", False]]
    assert ops[1].args["keys"] == ["svc.dns.a.x"]                   # removal first within its phase
    assert ops[2].args["facts"] == [["svc.dns.a.w", "2.2.2.2"], ["svc.dns.cname.x", "z"]]
    assert ops[2].guard.expect == (("svc.dns.a.w", None), ("svc.dns.cname.x", "y"))  # None: must not exist
    assert all(op.guard.serial == "S1" and op.device_name == "SRV1" for op in ops)
    assert len({op.op_id for op in ops}) == 3 and all(len(op.op_id) == 32 for op in ops)


def test_to_ops_refuses_unknown_keys():
    try:
        to_ops("k", "PC1", "S", (FactChange("foo.bar", 1, 2),), ())
    except ValueError:
        pass
    else:
        raise AssertionError("unknown key applied")


def test_verify():
    want = (FactChange("host.power", True, False), FactChange("svc.dns.a.x", "1.1.1.1", None),
            FactChange(f"{P}.mtu", 1400, 1500))
    assert verify(want, facts({"host.power": False, f"{P}.mtu": 1500})) == ()
    assert verify(want, facts({"host.power": "false", "svc.dns.a.x": "1.1.1.1", f"{P}.mtu": 1500})) == \
        ("host.power", "svc.dns.a.x")
    assert verify(want, ()) == ("host.power", f"{P}.mtu")


# --- property: undo of a diff gives back the original ------------------------------------

_V6 = [canonical_ipv6_addrs([{"address": "2001:DB8::1", "prefix": 64, "type": 0}]), canonical_ipv6_addrs([])]
_STR = st.sampled_from(["", "10.0.0.1", "192.168.1.5", "255.255.255.0", "RL", "x"])
_POOL: dict = {
    "host.power": st.booleans(), "host.gateway": _STR, "host.dns": _STR,
    "svc.ftp.enabled": st.booleans(), "svc.radius.port": st.integers(0, 2),
    "svc.ftp.user.bob.password": _STR, "svc.ftp.user.bob.perm": _STR,
    "svc.email.account.amy": _STR, "svc.ntp.md5": _STR,
    f"svc.http.page.{escape_name('index.html')}": _STR, f"svc.dns.a.{escape_name('lab.test')}": _STR,
    "svc.dhcp.Fa0.pool.p.start": _STR, "svc.dhcp.Fa0.pool.p.max": st.integers(0, 3),
    "svc.dhcp.Fa0.pool.p.network": _STR, "svc.dhcp.Fa0.pool.q.start": _STR,
    "svc.dhcp.Fa0.pool.q.max": st.integers(0, 3),
    "foo.unknown": st.integers(0, 3),
}
for _port in ("FastEthernet0", escape_name("Gig0/0.1")):
    _POOL.update({f"port.{_port}.dhcp": st.booleans(), f"port.{_port}.ip": _STR, f"port.{_port}.mask": _STR,
                  f"port.{_port}.mtu": st.one_of(st.integers(1499, 1500), st.booleans()),
                  f"port.{_port}.ipv6_addrs": st.sampled_from(_V6), f"port.{_port}.ipv6": st.booleans(),
                  f"port.{_port}.ipv6_auto": st.booleans()})


_ALWAYS = ["host.gateway", "host.dns"] + [f"port.{p}.{f}" for p in ("FastEthernet0", escape_name("Gig0/0.1"))
                                          for f in ("dhcp", "ip", "mask", "ipv6_addrs")]


@st.composite
def random_facts(draw):
    """Random facts; a host's addresses and DHCP flags are always read, so always present."""
    keys = draw(st.lists(st.sampled_from(sorted(set(_POOL) - set(_ALWAYS))), unique=True)) + _ALWAYS
    return tuple(sorted((k, draw(_POOL[k])) for k in keys))


def apply_ops(base: dict, ops) -> dict:
    """Run Ops like PT: every guard must hold when its Op runs; removing any key of a DHCP
    pool removes the whole pool."""
    out = dict(base)
    for op in ops:
        assert all((out.get(k) == v and type(out.get(k)) is type(v)) if v is not None else k not in out
                   for k, v in op.guard.expect), op.guard.expect
        if op.kind == "set_facts":
            out.update({k: v for k, v in op.args["facts"]})
        else:
            for k in op.args["keys"]:
                if ".pool." in k:
                    prefix = k.rsplit(".", 1)[0] + "."
                    out = {x: v for x, v in out.items() if not x.startswith(prefix)}
                out.pop(k, None)
    return out


@settings(max_examples=400, deadline=None)
@given(random_facts(), random_facts())
def test_inverse_of_diff_restores_every_non_volatile_key(a, b):
    ch = diff(a, b)
    inv, cannot = inverse(ch)
    ops = to_ops("k", "D", "S", inv, b)
    back = apply_ops(dict(b), ops)
    skip = volatile_keys(a) | set(cannot)                           # volatile in B is restored too
    da = dict(a)
    for key in (set(da) | set(dict(b))) - skip:
        if spec_for(key) is None:
            continue
        want, got = da.get(key), back.get(key)
        assert type(want) is type(got) and want == got, key
    assert verify(inv, tuple(back.items())) == ()
    # phase order, except a port's IPv6 addresses/auto-config go before turning its IPv6 off
    sets = [kv for op in ops if op.kind == "set_facts" for kv in op.args["facts"]]
    off = {k.split(".")[1] for k, v in sets if k.endswith(".ipv6") and v is False}
    phases = [(spec_for("port.x.ipv6").phase - 0.5 if k.endswith((".ipv6_addrs", ".ipv6_auto"))
               and k.split(".")[1] in off else spec_for(k).phase) for op in ops for k in
              ([k for k, _ in op.args["facts"]] if op.kind == "set_facts" else op.args["keys"])]
    assert phases == sorted(phases)
