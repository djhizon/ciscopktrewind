"""Package E: PTLab.run(op) for every OpKind, run on the mock lab under node, plus reply
parsing (unknown/expired/duplicate), secrets in details, and the Unsupported refusals."""

import json

import pytest

from ciscopktrewind.ops import Guard, Op
from ciscopktrewind.transports import guard
from ciscopktrewind.transports.pt import PTLab, config_fnv, parse_op_reply

from test_e_mock import RUN, NodePT, fake_guarded, lab_spec, needs_node


@pytest.fixture(autouse=True)
def _guarded(monkeypatch):
    monkeypatch.setattr(guard, "guarded", fake_guarded)


def op(kind, dev="PC1", serial="PC1SER", args=None, expect=(), op_id="op1"):
    return Op(op_id, kind, "k", dev, args or {}, Guard(serial, tuple(expect)))


def dev(state, name):
    return next(d for d in state["devices"] if d["name"] == name)


@pytest.fixture
def lab(tmp_path):
    send = NodePT(lab_spec(), tmp_path)
    return PTLab(send), send


# --- facts ---------------------------------------------------------------------------

@needs_node
def test_set_ip_keeps_mask_and_reads_back(lab):
    pt, send = lab
    r = pt.run(op("set_facts", args={"facts": [["port.FastEthernet0.ip", "10.9.9.9"]]},
                  expect=[("port.FastEthernet0.ip", "192.168.1.50")]))
    assert r.outcome == "applied" and r.readback == (("port.FastEthernet0.ip", "10.9.9.9"),)
    p = dev(send.state, "PC1")["ports"]["FastEthernet0"]
    assert (p["ip"], p["mask"]) == ("10.9.9.9", "255.255.255.0")


@needs_node
def test_stale_guard_changes_nothing(lab):
    pt, send = lab
    r = pt.run(op("set_facts", args={"facts": [["host.gateway", "1.1.1.1"]]}, expect=[("host.gateway", "9.9.9.9")]))
    assert r.outcome == "refused-stale" and "host.gateway" in r.detail
    assert dev(send.state, "PC1")["procs"]["HostIpProcess"]["gw"] == "192.168.1.1"


@needs_node
def test_serial_guard_and_missing_device(lab):
    pt, _ = lab
    assert pt.run(op("device_power", serial="OTHER", args={"on": False})).outcome == "refused-stale"
    assert pt.run(op("device_power", dev="NOPE", args={"on": False})).outcome == "refused-missing"


@needs_node
def test_every_host_setter(lab):
    pt, send = lab
    facts = [["host.dns", "8.8.4.4"], ["port.FastEthernet0.dhcp", False], ["port.FastEthernet0.ipv6", True],
             ["port.FastEthernet0.ipv6_auto", True],
             ["port.FastEthernet0.ipv6_addrs", '[{"address":"2001:db8::9","prefix":64,"type":0}]'],
             ["port.FastEthernet0.fw4", True], ["port.FastEthernet0.fw6", True], ["port.FastEthernet0.mtu", 1400],
             ["port.FastEthernet0.bw_auto", False], ["port.FastEthernet0.duplex_auto", False],
             ["port.FastEthernet0.mac", "0001.0002.0009"], ["port.FastEthernet0.power", False],
             ["host.power", False]]
    r = pt.run(op("set_facts", args={"facts": facts}))
    assert r.outcome == "applied", r.detail
    back = dict(r.readback)
    assert back["port.FastEthernet0.ipv6_addrs"] == '[{"address":"2001:DB8::9","prefix":64,"type":0}]'
    assert back["port.FastEthernet0.mtu"] == 1400 and back["host.power"] is False


@needs_node
def test_dhcp_pool_create_set_and_remove(lab):
    pt, send = lab
    f = "svc.dhcp.FastEthernet0.pool.LAN2."
    r = pt.run(op("set_facts", "SRV1", "SRVSER", {"facts": [
        [f + "network", "10.2.0.0"], [f + "mask", "255.255.0.0"], [f + "router", "10.2.0.1"],
        [f + "dns", "10.2.0.2"], [f + "start", "10.2.0.10"], [f + "max", 20]]}))
    assert r.outcome == "applied", r.detail
    pools = dev(send.state, "SRV1")["procs"]["DhcpServerMain"]["FastEthernet0"]["pools"]
    assert pools[-1] == {"name": "LAN2", "network": "10.2.0.0", "mask": "255.255.0.0", "router": "10.2.0.1",
                         "dns": "10.2.0.2", "start": "10.2.0.10", "max": 20, "end": "10.2.0.29"}
    r = pt.run(op("remove_facts", "SRV1", "SRVSER", {"keys": [f + k for k in ("network", "mask", "max")]}))
    assert r.outcome == "applied" and r.readback == ()
    assert [p["name"] for p in dev(send.state, "SRV1")["procs"]["DhcpServerMain"]["FastEthernet0"]["pools"]] == ["serverPool"]


@needs_node
def test_dns_records_ftp_users_services(lab):
    pt, send = lab
    r = pt.run(op("set_facts", "SRV1", "SRVSER", {"facts": [
        ["svc.dns.a.lab%2Etest", "192.168.1.99"], ["svc.dns.cname.mail%2Elab", "lab.test"],
        ["svc.ftp.user.cisco.perm", "RL"], ["svc.ftp.user.bob.password", "pw"], ["svc.ftp.user.bob.perm", "R"],
        ["svc.email.account.zed", "zz"], ["svc.ntp.key", 7], ["svc.radius.port", 1812], ["svc.https.enabled", False],
        ["svc.email.domain", "x.test"], ["svc.dhcp.FastEthernet0.enabled", False]]}))
    assert r.outcome == "applied", r.detail
    s = dev(send.state, "SRV1")["procs"]
    assert {"name": "lab.test", "ipAddress": "192.168.1.99", "pduType": "DnsRrA"} in s["DnsServerProcess"]["rr"]
    assert ["cisco", "cisco", "RL"] in s["FtpServer"]["users"] and ["bob", "pw", "R"] in s["FtpServer"]["users"]
    r = pt.run(op("remove_facts", "SRV1", "SRVSER", {"keys": ["svc.dns.cname.www%2Elab%2Etest",
                                                             "svc.ftp.user.bob.password", "svc.ftp.user.bob.perm"]}))
    assert r.outcome == "applied", r.detail
    assert all(x["name"] != "www.lab.test" for x in dev(send.state, "SRV1")["procs"]["DnsServerProcess"]["rr"])


@needs_node
def test_existing_page_edits_new_page_refused(lab):
    pt, send = lab
    ok = pt.run(op("set_facts", "SRV1", "SRVSER", {"facts": [["svc.http.page.index%2Ehtml", "<b>new</b>"]]}))
    assert ok.outcome == "applied"
    bad = pt.run(op("set_facts", "SRV1", "SRVSER", {"facts": [["svc.http.page.new%2Ehtml", "x"]],}, op_id="op2"))
    assert bad.outcome == "failed" and "exists" in bad.detail
    assert "new.html" not in dev(send.state, "SRV1")["procs"]["HttpServer"]["pages"]


@pytest.mark.parametrize("args", [
    {"keys": ["svc.http.page.index%2Ehtml"]}, {"keys": ["svc.email.account.bob"]}, {"keys": ["host.gateway"]},
])
def test_unremovable_keys_are_refused_before_sending(args):
    sent = []
    r = PTLab(lambda js, t: sent.append(js)).run(op("remove_facts", args=args))
    assert r.outcome == "failed" and sent == []


@pytest.mark.parametrize("facts", [
    [["svc.dhcp.Fa0.pool.P.tftp", "1.1.1.1"]], [["nonsense.key", "x"]], [["port.Fa0.mtu", "1500"]],
    [["host.power", "yes"]], [["port.Fa0.ipv6_addrs", "not json"]],
])
def test_unsupported_sets_are_refused_before_sending(facts):
    sent = []
    r = PTLab(lambda js, t: sent.append(js)).run(op("set_facts", args={"facts": facts}))
    assert r.outcome == "failed" and sent == []


# --- IOS -------------------------------------------------------------------------------

@needs_node
def test_ios_commands_with_config_guard(lab):
    pt, send = lab
    cmds = [["global", "interface GigabitEthernet0/0"], ["", "description x"]]
    stale = pt.run(op("ios_commands", "R1", "FTX1-", {"commands": cmds}, [("config", "00000000")]))
    assert stale.outcome == "refused-stale" and "typed" not in dev(send.state, "R1")
    r = pt.run(op("ios_commands", "R1", "FTX1-", {"commands": cmds}, [("config", config_fnv(RUN))], "op2"))
    assert r.outcome == "applied"
    back = dict(r.readback)
    assert back["typed"] == 2 and back["config"] == config_fnv(dev(send.state, "R1")["run"])
    assert dev(send.state, "R1")["typed"] == cmds


@needs_node
def test_ios_commands_stop_at_first_rejection(tmp_path):
    spec = lab_spec()
    spec["devices"][0]["reject"] = ["bogus"]
    send = NodePT(spec, tmp_path)
    r = PTLab(send).run(op("ios_commands", "R1", "FTX1-", {"commands": [
        ["global", "ip route 1.0.0.0 255.0.0.0 null0"], ["global", "bogus"], ["global", "never"]]}))
    assert r.outcome == "partial" and dict(r.readback)["rejected"] == 1 and dict(r.readback)["status"] == 2
    assert "bogus" not in r.detail and [c for _, c in dev(send.state, "R1")["typed"]] == [
        "ip route 1.0.0.0 255.0.0.0 null0", "bogus"]


# --- canvas ----------------------------------------------------------------------------

@needs_node
def test_link_create_console_uses_8108(lab):
    pt, send = lab
    busy = pt.run(op("link_create", args={"a_port": "FastEthernet0", "b_key": "x", "b_name": "R1",
                                         "b_port": "GigabitEthernet0/0", "cable": "8100"},
                     expect=[("link:FastEthernet0", "")]))
    assert busy.outcome == "refused-stale"
    pt.run(op("link_delete", args={"a_port": "FastEthernet0"}, op_id="d1"))
    assert send.state["links"] == []
    r = pt.run(op("link_create", args={"a_port": "FastEthernet0", "b_key": "x", "b_name": "R1",
                                      "b_port": "GigabitEthernet0/0", "cable": "8102"},
                  expect=[("link:FastEthernet0", "")], op_id="c2"))
    assert r.outcome == "applied", r.detail
    assert dict(r.readback) == {"link:FastEthernet0": "R1:GigabitEthernet0/0", "cable": "8102"}


@needs_node
def test_link_create_with_int_enum_from_topology(lab):
    pt, send = lab
    pt.run(op("link_delete", args={"a_port": "FastEthernet0"}, op_id="d1"))
    r = pt.run(op("link_create", args={"a_port": "FastEthernet0", "b_key": "x", "b_name": "R1",
                                      "b_port": "GigabitEthernet0/0", "cable": 8101}, op_id="c3"))
    assert r.outcome == "applied" and dict(r.readback)["cable"] == "8101"


@needs_node
def test_link_delete_missing(lab):
    pt, _ = lab
    assert pt.run(op("link_delete", "R1", "FTX1-", {"a_port": "GigabitEthernet0/0"})).outcome == "refused-missing"
    assert pt.run(op("link_delete", "R1", "FTX1-", {"a_port": "Nope0"})).outcome == "refused-missing"


@needs_node
def test_device_remove_rename_move_power(lab):
    pt, send = lab
    r = pt.run(op("device_rename", args={"new_name": "R1"}))
    assert r.outcome == "refused-stale"
    r = pt.run(op("device_rename", args={"new_name": "Lab-PC"}, op_id="r2"))
    assert r.outcome == "applied" and r.readback == (("name", "Lab-PC"),)
    r = pt.run(op("device_move", "Lab-PC", args={"x": 123.0, "y": 456}, op_id="m"))
    assert r.outcome == "applied" and r.readback == (("x", 123), ("y", 456))
    r = pt.run(op("device_power", "Lab-PC", args={"on": False}, op_id="p"))
    assert r.outcome == "applied" and r.readback == (("power", False),)
    r = pt.run(op("device_remove", "Lab-PC", args={"cables": []}, op_id="x"))
    assert r.outcome == "applied" and dict(r.readback) == {"present": False, "links": 0}
    assert all(d["name"] != "Lab-PC" for d in send.state["devices"]) and send.state["links"] == []


@needs_node
def test_notes_and_description(lab):
    pt, send = lab
    def canvas(kind, args, i):
        return Op(i, kind, "", "", args)
    r = pt.run(canvas("note_add", {"text": "hello", "x": 5, "y": 6}, "n1"))
    assert r.outcome == "applied" and dict(r.readback)["text"] == "hello"
    r = pt.run(canvas("note_change", {"note_id": "{n1}", "text": "VLAN 20"}, "n2"))
    assert r.outcome == "applied"
    r = pt.run(canvas("note_remove", {"note_id": "{n1}"}, "n3"))
    assert r.outcome == "applied" and [n["id"] for n in send.state["notes"]] == ["{n2}"]
    assert pt.run(canvas("note_remove", {"note_id": "{zz}"}, "n4")).outcome == "refused-missing"
    r = pt.run(canvas("description_set", {"text": "Lab 4"}, "n5"))
    assert r.outcome == "applied" and send.state["desc"] == "Lab 4"


# --- replies -----------------------------------------------------------------------------

@pytest.mark.parametrize("reply", [None, "PT_ERROR: TypeError", "garbage", "[1,2]",
                                   json.dumps({"outcome": "weird"}), json.dumps({"outcome": "applied", "op_id": "other"}),
                                   json.dumps({"outcome": "applied", "readback": [[1, 2]]})])
def test_unreadable_or_missing_replies_are_unknown(reply):
    calls = []
    r = PTLab(lambda js, t: calls.append(1) or reply).run(op("device_power", args={"on": True}))
    assert r.outcome == "unknown" and len(calls) == 1              # never re-sent


def test_sender_exception_is_unknown_and_not_resent():
    calls = []

    def boom(js, t):
        calls.append(1)
        raise OSError("socket closed")
    assert PTLab(boom).run(op("device_power", args={"on": True})).outcome == "unknown" and calls == [1]


def test_expired_and_duplicate():
    o = op("device_power", args={"on": True})
    assert parse_op_reply('"expired"', o).outcome == "expired"
    assert parse_op_reply(json.dumps({"outcome": "expired"}), o).outcome == "expired"
    r = parse_op_reply(json.dumps({"op_id": "op1", "outcome": "applied", "readback": [["power", True]],
                                   "duplicate": True}), o)
    assert r.duplicate and r.outcome == "applied" and r.readback == (("power", True),)
    env = json.dumps({"rid": "x", "ok": True, "data": {"op_id": "op1", "outcome": "applied"}})
    assert parse_op_reply(env, o).outcome == "applied"


def test_guarded_gets_op_id_and_expiry(monkeypatch):
    seen = {}

    def spy(js, op_id, exp):
        seen.update(op_id=op_id, exp=exp)
        return "/*guarded*/" + js
    monkeypatch.setattr(guard, "guarded", spy)
    sent = []
    PTLab(lambda js, t: sent.append(js)).run(Op("abc", "device_power", "k", "PC1", {"on": True}, expires_in_s=5))
    import time
    assert seen["op_id"] == "abc" and 0 < seen["exp"] - time.time() * 1000 <= 5000
    assert sent[0].startswith("/*guarded*/")


@needs_node
def test_secret_never_in_detail(tmp_path):
    spec = lab_spec()
    send = NodePT(spec, tmp_path)
    # Make the FTP setter throw with the password in its message, as a hostile PT might.
    send.state["devices"][3]["procs"]["FtpServer"]["users"] = None
    r = PTLab(send).run(op("set_facts", "SRV1", "SRVSER", {"facts": [["svc.ftp.user.eve.password", "Sup3rSecret"]]}))
    assert r.outcome in ("failed", "partial") and "Sup3rSecret" not in r.detail and "Sup3rSecret" not in repr(r)
    js_err = parse_op_reply(json.dumps({"outcome": "failed", "detail": "Packet Tracer error: bad Sup3rSecret"}),
                            op("set_facts", args={"facts": [["svc.ftp.user.eve.password", "Sup3rSecret"]]}))
    assert "Sup3rSecret" not in js_err.detail
    ios = parse_op_reply(json.dumps({"outcome": "partial", "detail": "Packet Tracer error: enable secret Hunter22"}),
                         op("ios_commands", args={"commands": [["global", "enable secret Hunter22"]]}))
    assert "Hunter22" not in ios.detail


# --- with package A's real guard.guarded --------------------------------------------------

_REAL_GUARDED = guard.guarded   # captured at import, before any fixture swaps in a fake


def _real_guarded():
    # Not importlib.reload(guard): that leaves other modules holding stale exception classes.
    return _REAL_GUARDED


@needs_node
def test_real_guarded_ledger_and_expiry(tmp_path):
    import time
    from test_e_mock import run_node
    real = _real_guarded()
    o = op("device_power", args={"on": False}, op_id="led1")
    js = real(__import__("ciscopktrewind.transports.pt_js", fromlist=["op_js"]).op_js(o), o.op_id,
              int(time.time() * 1000) + 60000)
    both = ("var R = [], __rr = reportResult; reportResult = function (x) { R.push(x); };"
            + js + js + "__rr(R);")
    out, state = run_node(both, lab_spec(), str(tmp_path))
    first, second = (parse_op_reply(x, o) for x in out)
    assert first.outcome == "applied" and not first.duplicate
    assert second.outcome == "applied" and second.duplicate
    o2 = op("device_power", args={"on": False}, op_id="led2")
    late = real(__import__("ciscopktrewind.transports.pt_js", fromlist=["op_js"]).op_js(o2), o2.op_id, 1)
    out, state = run_node(late, lab_spec(), str(tmp_path))
    assert parse_op_reply(out, o2).outcome == "expired" and dev(state, "PC1")["power"] is True


@needs_node
def test_peer_link_and_name_free_guards(lab):
    pt, send = lab
    args = {"a_port": "GigabitEthernet0/0", "b_key": "x", "b_name": "SW1", "b_port": "FastEthernet0/1", "cable": 8100}
    r = pt.run(op("link_create", "R1", "FTX1-", args, [("peer_link:SW1:FastEthernet0/1", "")]))
    assert r.outcome == "refused-stale" and len(send.state["links"]) == 1
    r = pt.run(op("link_create", "R1", "FTX1-", args, [("peer_link:NOPE:Fa0", "")], "g2"))
    assert r.outcome == "refused-missing"
    r = pt.run(op("device_power", args={"on": True}, expect=[("peer_link:SW1:FastEthernet0/1", "PC1:FastEthernet0")],
                  op_id="g3"))
    assert r.outcome == "applied"
    assert pt.run(op("device_rename", args={"new_name": "X9"}, expect=[("name_free:R1", True)],
                     op_id="g4")).outcome == "refused-stale"
    assert pt.run(op("device_rename", args={"new_name": "X9"}, expect=[("name_free:PC1", True)],
                     op_id="g5")).outcome == "applied"                # only this device has it
    assert pt.run(op("device_power", "R1", "FTX1-", {"on": True}, [("name_free:Lab:1", True)],
                     "g6")).outcome == "applied"


@needs_node
def test_vlans_guard(lab):
    from ciscopktrewind.model import VlanEntry
    from ciscopktrewind.transports.pt_js import vlans_fnv
    pt, _ = lab
    good = vlans_fnv([VlanEntry(1, "default")])
    assert pt.run(op("device_power", "SW1", "FOC2-", {"on": True}, [("vlans", good)])).outcome == "applied"
    bad = vlans_fnv([VlanEntry(1, "default"), VlanEntry(10, "STAFF")])
    assert pt.run(op("device_power", "SW1", "FOC2-", {"on": True}, [("vlans", bad)], "v2")).outcome == "refused-stale"


@needs_node
def test_vlan_fnv_parity(tmp_path):
    from ciscopktrewind.model import VlanEntry
    from ciscopktrewind.transports.pt_js import vlans_fnv
    from test_e_mock import run_node
    table = [[30, "V\u00e9 x"], [1, "default"], [1002, "fddi-default"], [10, "STAFF"]]
    spec = lab_spec()
    dev(spec, "SW1")["vlans"] = table
    from ciscopktrewind.transports.pt_js import LIB
    js = LIB + "reportResult(__vlanHash(ipc.network().getDevice('SW1')));"
    out, _ = run_node(js, spec, str(tmp_path))
    assert out == vlans_fnv([VlanEntry(n, m) for n, m in table])


class _Req:
    """A package-A style sender: request() returns data or raises."""

    def __init__(self, result):
        self.result, self.calls = result, 0

    def request(self, js, timeout):
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def __call__(self, js, timeout):
        raise AssertionError("request() must be preferred")


def test_request_api_is_used_and_no_reply_is_unknown():
    from ciscopktrewind.transports import pt_bridge
    from ciscopktrewind.transports.guard import MisdeliveredReply
    o = op("device_power", args={"on": True})
    ok = _Req({"op_id": "op1", "outcome": "applied", "readback": [["power", True]]})
    assert PTLab(ok).run(o).outcome == "applied" and ok.calls == 1
    for exc in (pt_bridge.NoReply("rid"), MisdeliveredReply("x"), OSError("x")):
        s = _Req(exc)
        assert PTLab(s).run(o).outcome == "unknown" and s.calls == 1
    s = _Req(json.dumps({"devices": [], "others": [], "links": []}))
    assert PTLab(s).read_lab().complete
    from ciscopktrewind.transports import TransportError
    with pytest.raises(TransportError):
        PTLab(_Req(pt_bridge.NoReply("rid"))).read_lab()
    with pytest.raises(TransportError):
        PTLab(_Req(MisdeliveredReply("x"))).read_lab()
