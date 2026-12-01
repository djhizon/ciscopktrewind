"""Package E: PTLab.read_lab v2 (hosts with facts, topology, services, errors), run on the
mock lab under node, plus pure reply-parsing cases."""

import json

import pytest

from ciscopktrewind.facts import spec_for
from ciscopktrewind.store import device_key
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.transports import TransportError
from ciscopktrewind.transports.pt import PTLab, topo_key

from test_e_mock import NodePT, lab_spec, needs_node


@needs_node
def test_fast_read_has_ios_hosts_topology(tmp_path):
    st = PTLab(NodePT(lab_spec(), tmp_path)).read_lab()
    assert [n for n, _ in st.devices] == ["R1", "SW1"]
    assert st.complete and st.errors == () and isinstance(st.pt_time_ms, int)
    hosts = dict(st.hosts)
    assert set(hosts) == {"PC1", "SRV1"}
    pc = dict(hosts["PC1"].facts)
    assert pc["host.gateway"] == "192.168.1.1" and pc["host.dns"] == "8.8.8.8" and pc["host.power"] is True
    assert pc["port.FastEthernet0.ip"] == "192.168.1.50" and pc["port.FastEthernet0.mtu"] == 1500
    assert pc["port.FastEthernet0.ipv6_addrs"] == '[{"address":"2001:DB8::1","prefix":64,"type":0}]'
    assert hosts["PC1"].unread == ("svc.",)            # fast tier: services not read this poll
    assert not any(k.startswith("svc.") for k, _ in hosts["SRV1"].facts)
    assert all(spec_for(k) for _, s in st.hosts for k, _ in s.facts)
    assert hosts["PC1"].identity == DeviceIdentity("PC-PT", "PC1SER", "PC1")
    # 0.2 fields kept
    assert ("PC1", "PC-PT", "PC1SER") in st.others and st.links == (("PC1", "FastEthernet0", "SW1", "FastEthernet0/1", "8100"),)
    topo = st.topology
    assert [d.name for d in topo.devices] == sorted([d.name for d in topo.devices], key=lambda n: [
        x.key for x in topo.devices if x.name == n][0])
    names = {d.name: d for d in topo.devices}
    assert set(names) == {"R1", "SW1", "PC1", "SRV1"}                    # no Power Distribution
    assert names["PC1"].key == device_key(DeviceIdentity("PC-PT", "PC1SER", "")) and not names["PC1"].weak_key
    assert names["R1"].type == 0 and names["SRV1"].x == 400 and names["SRV1"].power is True
    (lk,) = topo.links
    ends = sorted([(names["PC1"].key, "FastEthernet0"), (names["SW1"].key, "FastEthernet0/1")])
    assert (lk.a_key, lk.a_port, lk.b_key, lk.b_port, lk.cable) == (*ends[0], *ends[1], "8100")
    assert [(n.id, n.text, n.x, n.y) for n in topo.notes] == [("{n1}", "VLAN 10 here", 10, 20)]
    assert topo.description == "Lab 3"


@needs_node
def test_full_read_has_services(tmp_path):
    lab = PTLab(NodePT(lab_spec(), tmp_path))
    st = lab.read_lab(tier="full")
    srv = dict(dict(st.hosts)["SRV1"].facts)
    assert dict(st.hosts)["SRV1"].unread == ()
    want = {
        "svc.dhcp.FastEthernet0.enabled": True,
        "svc.dhcp.FastEthernet0.pool.serverPool.network": "192.168.1.0",
        "svc.dhcp.FastEthernet0.pool.serverPool.max": 50,
        "svc.dns.enabled": True,
        "svc.dns.a.lab%2Etest": "192.168.1.10",
        "svc.dns.cname.www%2Elab%2Etest": "lab.test",
        "svc.http.enabled": True, "svc.https.enabled": True,
        "svc.http.page.index%2Ehtml": "<html>hi</html>",
        "svc.ftp.enabled": True, "svc.ftp.user.cisco.password": "cisco", "svc.ftp.user.cisco.perm": "RWDNL",
        "svc.email.smtp": True, "svc.email.pop3": True, "svc.email.domain": "lab.test",
        "svc.email.account.bob": "pw1", "svc.email.account.amy": "pw2",
        "svc.ntp.enabled": True, "svc.ntp.auth": False, "svc.ntp.key": 1, "svc.ntp.md5": "k",
        "svc.syslog.enabled": True, "svc.tftp.enabled": True, "svc.radius.port": 1645,
    }
    for k, v in want.items():
        assert srv[k] == v and type(srv[k]) is type(v), k
    assert lab.last_modes == {"activity": False, "simulation": False, "realtime": True}


@needs_node
@pytest.mark.parametrize("raw", ["bob:p:w", "bob:pw,x", "bob:pw,bob:pw2"])
def test_ambiguous_email_accounts_are_unread_not_guessed(tmp_path, raw):
    spec = lab_spec()
    spec["devices"][3]["procs"]["EmailServer"]["raw"] = raw
    st = PTLab(NodePT(spec, tmp_path)).read_lab(tier="full")
    srv = dict(st.hosts)["SRV1"]
    assert "svc.email.account." in srv.unread
    assert not any(k.startswith("svc.email.account.") for k, _ in srv.facts)
    assert st.complete
    assert not any("pw" in e for e in st.errors)                         # no secret in errors


@needs_node
def test_one_bad_device_does_not_blind_the_read(tmp_path):
    spec = lab_spec()
    spec["devices"].insert(1, {"name": "BAD1", "boom": True})
    st = PTLab(NodePT(spec, tmp_path)).read_lab()
    assert not st.complete
    assert any(e.startswith("BAD1:") for e in st.errors)
    assert [n for n, _ in st.devices] == ["R1", "SW1"] and set(dict(st.hosts)) == {"PC1", "SRV1"}


@needs_node
def test_one_bad_port_or_service_is_unread_only(tmp_path):
    spec = lab_spec()
    spec["devices"][2]["ports"]["Bluetooth"] = {"boom": True}
    spec["devices"][3]["procs"]["DnsServerProcess"]["rr"] = None               # getSize... throws
    st = PTLab(NodePT(spec, tmp_path)).read_lab(tier="full")
    assert st.complete                                                         # sections don't blind the watcher
    pc, srv = dict(st.hosts)["PC1"], dict(st.hosts)["SRV1"]
    assert "port.Bluetooth." in pc.unread and dict(pc.facts)["port.FastEthernet0.ip"] == "192.168.1.50"
    assert "svc.dns." in srv.unread and "svc.ftp.enabled" in dict(srv.facts)
    assert any(e.startswith("PC1: port.Bluetooth.") for e in st.errors)


@needs_node
def test_duplicate_dns_names_are_unread(tmp_path):
    spec = lab_spec()
    spec["devices"][3]["procs"]["DnsServerProcess"]["rr"].append(
        {"name": "lab.test", "ipAddress": "10.0.0.9", "pduType": "DnsRrA"})
    srv = dict(PTLab(NodePT(spec, tmp_path)).read_lab(tier="full").hosts)["SRV1"]
    assert "svc.dns.a.lab%2Etest" in srv.unread and "svc.dns.a.lab%2Etest" not in dict(srv.facts)


@needs_node
def test_weird_names_round_trip(tmp_path):
    spec = lab_spec()
    evil = 'P"C\\1</script>\u00e9\u2028.x' + "n" * 80
    spec["devices"][2]["name"] = evil
    spec["devices"][2]["ports"] = {'Fa"0.1\\': spec["devices"][2]["ports"]["FastEthernet0"]}
    spec["links"] = []
    send = NodePT(spec, tmp_path)
    st = PTLab(send).read_lab(console=True, startup=(evil,))
    host = dict(st.hosts)[evil]
    assert "port.Fa\"0%2E1\\.ip" in dict(host.facts)
    assert "</script>" not in send.sent[0] and "\u2028" not in send.sent[0]


@needs_node
def test_empty_serial_is_weak(tmp_path):
    spec = lab_spec()
    spec["devices"][2]["serial"] = ""
    st = PTLab(NodePT(spec, tmp_path)).read_lab()
    d = {x.name: x for x in st.topology.devices}["PC1"]
    assert d.weak_key and d.key == topo_key("PC-PT", "", "PC1")[0]
    assert d.key != topo_key("PC-PT", "PC1", "x")[0]


def test_02_shaped_reply_still_reads():
    reply = {"devices": [], "others": [], "links": []}
    st = PTLab(lambda js, t: json.dumps(reply)).read_lab()
    assert st.topology is None and st.complete and st.hosts == ()


def test_bad_flag_marks_incomplete():
    reply = {"devices": [], "others": [], "links": [], "topo": [], "hosts": [], "bad": True,
             "errors": ["cable 3: could not be read (x)"], "t": 5}
    st = PTLab(lambda js, t: json.dumps(reply)).read_lab()
    assert not st.complete and st.errors == ("cable 3: could not be read (x)",) and st.pt_time_ms == 5


@pytest.mark.parametrize("reply", [None, "PT_ERROR: boom", "nope", json.dumps({"devices": 1}),
                                   json.dumps({"devices": [], "others": [], "links": [], "hosts": [{"n": "X", "f": 3}]})])
def test_unreadable_replies_are_transport_errors(reply):
    with pytest.raises(TransportError):
        PTLab(lambda js, t: reply).read_lab()


def test_tier_is_checked():
    with pytest.raises(ValueError):
        PTLab(lambda js, t: "{}").read_lab(tier="slow")


def test_full_flag_reaches_js():
    sent = []
    PTLab(lambda js, t: sent.append(js) or json.dumps({"devices": [], "others": [], "links": []})).read_lab(tier="full")
    assert "var FULL = true;" in sent[0]


@needs_node
def test_modes(tmp_path):
    spec = lab_spec()
    spec["sim"] = True
    spec["pka"] = True
    assert PTLab(NodePT(spec, tmp_path)).modes() == {"activity": True, "simulation": True, "realtime": False}


@needs_node
def test_ip_mask_gateway_dns_always_reported(tmp_path):
    spec = lab_spec()
    spec["devices"][2]["procs"] = {}                                # no HostIp / DnsClient process
    spec["devices"][2]["ports"]["FastEthernet0"].update(ip="0.0.0.0", mask="", v6=[])
    pc = dict(dict(PTLab(NodePT(spec, tmp_path)).read_lab().hosts)["PC1"].facts)
    assert pc["host.gateway"] == "" and pc["host.dns"] == ""
    assert pc["port.FastEthernet0.ip"] == "0.0.0.0" and pc["port.FastEthernet0.mask"] == ""
    assert pc["port.FastEthernet0.ipv6_addrs"] == "[]"


def test_tier_is_reported():
    reply = json.dumps({"devices": [], "others": [], "links": []})
    assert PTLab(lambda js, t: reply).read_lab().tier == "fast"
    assert PTLab(lambda js, t: reply).read_lab(tier="full").tier == "full"
