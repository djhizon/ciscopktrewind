"""Package E: one test per accepted review item (2026-12-01)."""

import json

import pytest

from ciscopktrewind.ops import Guard, Op
from ciscopktrewind.transports import TransportError, guard
from ciscopktrewind.transports.pt import IOS_WITHHELD, PTLab, PTTransport, parse_op_reply
from ciscopktrewind.transports.pt_js import LIB, _js

from test_e_mock import NodePT, fake_guarded, lab_spec, needs_node, run_node


@pytest.fixture(autouse=True)
def _guarded(monkeypatch):
    monkeypatch.setattr(guard, "guarded", fake_guarded)


def op(kind, dev="PC1", serial="PC1SER", args=None, expect=(), op_id="op1"):
    return Op(op_id, kind, "k", dev, args or {}, Guard(serial, tuple(expect)))


def dev(state, name):
    return next(d for d in state["devices"] if d["name"] == name)


@needs_node
def test_1_ipv6_off_in_the_order_given(tmp_path):
    spec = lab_spec()
    dev(spec, "PC1")["ports"]["FastEthernet0"].update(ipv6=True, ipv6_auto=True)
    send = NodePT(spec, tmp_path)
    r = PTLab(send).run(op("set_facts", args={"facts": [["port.FastEthernet0.ipv6_addrs", "[]"],
                                                        ["port.FastEthernet0.ipv6_auto", False],
                                                        ["port.FastEthernet0.ipv6", False]]}))
    assert r.outcome == "applied", r.detail
    p = dev(send.state, "PC1")["ports"]["FastEthernet0"]
    assert p["v6"] == [] and p["ipv6_auto"] is False and p["ipv6"] is False


def test_2_apply_stops_when_the_last_line_of_a_chunk_is_rejected():
    sent = []

    def send(js, t):
        sent.append(js)
        return json.dumps({"found": True, "results": [[0, ""], [2, "% Invalid"]]})
    out = PTTransport("R1", send, chunk=2).apply([("global", "a"), ("global", "b"), ("global", "c")])
    assert len(sent) == 1 and [r.status for r in out] == [0, 2]


@pytest.mark.parametrize("fail", ["begin", "end"])
def test_3_save_buffer_released_and_end_is_best_effort(fail):
    ends = []

    def send(js, t):
        if "fileSaveToBytes" in js:
            if fail == "begin":
                raise TransportError("x")
            return json.dumps({"len": 2})
        if "slice.call" in js:
            return json.dumps([1, 2])
        ends.append(1)
        if fail == "end":
            raise TransportError("end failed")
        return "1"
    if fail == "begin":
        with pytest.raises(TransportError):
            PTLab(send).save_to_bytes()
    else:
        assert PTLab(send).save_to_bytes() == b"\x01\x02"
    assert ends == [1]


@needs_node
def test_4_link_create_checks_the_other_device_serial(tmp_path):
    send = NodePT(lab_spec(), tmp_path)
    pt = PTLab(send)
    pt.run(op("link_delete", args={"a_port": "FastEthernet0"}, op_id="d"))
    args = {"a_port": "FastEthernet0", "b_key": "x", "b_name": "R1", "b_port": "GigabitEthernet0/0", "cable": 8100}
    assert pt.run(op("link_create", args={**args, "b_serial": "WRONG"}, op_id="c1")).outcome == "refused-stale"
    assert send.state["links"] == []
    r = pt.run(op("link_create", args={**args, "b_serial": "FTX1-"}, op_id="c2"))
    assert r.outcome == "applied"
    # link: guard compares the peer by serial when the op knows it
    r = pt.run(op("link_create", args={**args, "b_serial": "WRONG"},
                  expect=[("link:FastEthernet0", "R1:GigabitEthernet0/0")], op_id="c3"))
    assert r.outcome == "refused-stale"


@needs_node
def test_5_note_and_description_guards(tmp_path):
    pt = PTLab(NodePT(lab_spec(), tmp_path))

    def canvas(kind, args, expect, i):
        return Op(i, kind, "", "", args, Guard(None, tuple(expect)))
    assert pt.run(canvas("note_change", {"note_id": "{n1}", "text": "x"}, [("note:{n1}", "old")], "a")).outcome \
        == "refused-stale"
    assert pt.run(canvas("note_change", {"note_id": "{n1}", "text": "x"}, [("note:{n1}", "VLAN 10 here")], "b")
                  ).outcome == "applied"
    assert pt.run(canvas("note_add", {"text": "y", "x": 1, "y": 1}, [("note:{n9}", None)], "c")).outcome == "applied"
    assert pt.run(canvas("description_set", {"text": "z"}, [("description", "nope")], "d")).outcome == "refused-stale"
    assert pt.run(canvas("description_set", {"text": "z"}, [("description", "Lab 3")], "e")).outcome == "applied"


@needs_node
def test_6_device_without_power_or_position_is_an_error_not_incomplete(tmp_path):
    spec = lab_spec()
    dev(spec, "PC1")["odd"] = True
    st = PTLab(NodePT(spec, tmp_path)).read_lab()
    assert st.complete and any(e.startswith("PC1: position or power") for e in st.errors)
    assert "PC1" in {d.name for d in st.topology.devices} and "PC1" in dict(st.hosts)


@needs_node
def test_7_page_caps_and_targeted_reads(tmp_path):
    spec = lab_spec()
    pages = dev(spec, "SRV1")["procs"]["HttpServer"]["pages"]
    pages["big.html"] = "x" * 70000
    for i in range(5):
        pages[f"p{i}.html"] = "y" * 60000
    send = NodePT(spec, tmp_path)
    srv = dict(PTLab(send).read_lab(tier="full").hosts)["SRV1"]
    facts = dict(srv.facts)
    assert "svc.http.page.big%2Ehtml" in srv.unread and "svc.http.page.big%2Ehtml" not in facts
    kept = [k for k in facts if k.startswith("svc.http.page.")]
    assert sum(len(facts[k]) for k in kept) <= 262144
    assert all(k in facts or k in srv.unread for k in ["svc.http.page.p%d%%2Ehtml" % i for i in range(5)])
    send.state["pageReads"] = 0
    r = PTLab(send).run(op("set_facts", "SRV1", "SRVSER", {"facts": [["host.gateway", "10.0.0.1"]]},
                           [("host.gateway", "192.168.1.1")]))
    assert r.outcome == "applied" and send.state["pageReads"] == 0       # no page read for a gateway op


@needs_node
def test_8_unread_full_key_does_not_cover_longer_names(tmp_path):
    js = LIB + ("var R = {u: ['svc.dns.a.lab', 'port.Fa0.']};"
                "reportResult(JSON.stringify([__unreadCovers(R, 'svc.dns.a.lab'), __unreadCovers(R, 'svc.dns.a.lab2'),"
                "__unreadCovers(R, 'port.Fa0.ip'), __unreadCovers(R, 'port.Fa01.ip')]));")
    out, _ = run_node(js, lab_spec(), str(tmp_path))
    assert json.loads(out) == [True, False, True, False]


@needs_node
def test_9_ios_readback_has_vlans(tmp_path):
    r = PTLab(NodePT(lab_spec(), tmp_path)).run(op("ios_commands", "SW1", "FOC2-",
                                                   {"commands": [["global", "vlan 10"]]}))
    back = dict(r.readback)
    assert r.outcome == "applied" and len(back["vlans"]) == 8 and "config" in back


def test_10_ios_details_from_pt_are_withheld():
    o = op("ios_commands", args={"commands": [["global", "enable secret Hunter22"]]})
    for raw in ["PT_ERROR: SyntaxError near Hunter22", json.dumps({"outcome": "partial", "detail": "boom Hunter22"})]:
        r = parse_op_reply(raw, o)
        assert "Hunter22" not in r.detail
    assert parse_op_reply(json.dumps({"outcome": "partial", "detail": "boom Hunter22"}), o).detail == IOS_WITHHELD
    assert parse_op_reply(json.dumps({"outcome": "partial", "detail": "line 2 of 3 was rejected (status 2)"}),
                          o).detail == "line 2 of 3 was rejected (status 2)"
    f = op("set_facts", args={"facts": [["svc.ftp.user.bob.perm", "R"]]})
    r = parse_op_reply(json.dumps({"outcome": "partial", "detail": "err oldpass",
                                   "readback": [["svc.ftp.user.bob.password", "oldpass"]]}), f)
    assert "oldpass" not in r.detail


@needs_node
def test_10_js_scrubs_the_read_side_ftp_password(tmp_path):
    send = NodePT(lab_spec(), tmp_path)
    ftp = send.state["devices"][3]["procs"]["FtpServer"]
    ftp["users"] = [["cisco", "OldSecret9", "RWDNL"]]
    ftp["throwAdd"] = True                 # PT's error echoes the re-added user's password
    r = PTLab(send).run(op("set_facts", "SRV1", "SRVSER", {"facts": [["svc.ftp.user.cisco.perm", "R"]]}))
    assert r.outcome == "partial" and "bad user cisco" in r.detail and "OldSecret9" not in r.detail


@needs_node
def test_11_email_add_existing_is_partial_not_applied(tmp_path):
    r = PTLab(NodePT(lab_spec(), tmp_path)).run(op("set_facts", "SRV1", "SRVSER",
                                                   {"facts": [["svc.email.account.bob", "newpw"]]}))
    assert r.outcome == "partial" and "newpw" not in r.detail


def test_js_values_stay_escaped():
    assert "<" not in _js("<b>")


# --- PT crash (real-PT proof): getPage / setPageContents with HTTP off -----------------------

def _http_off(spec):
    dev(spec, "SRV1")["procs"]["HttpServer"]["on"] = False
    return spec


@needs_node
def test_http_off_full_read_never_calls_getpage(tmp_path):
    st = PTLab(NodePT(_http_off(lab_spec()), tmp_path)).read_lab(tier="full")   # mock fails on a crash
    srv = dict(st.hosts)["SRV1"]
    facts = dict(srv.facts)
    assert facts["svc.http.enabled"] is False and "svc.http.page." in srv.unread
    assert not any(k.startswith("svc.http.page.") for k in facts) and st.complete


@needs_node
def test_http_off_page_op_refused_before_touching_pt(tmp_path):
    send = NodePT(_http_off(lab_spec()), tmp_path)
    r = PTLab(send).run(op("set_facts", "SRV1", "SRVSER", {"facts": [["svc.http.page.index%2Ehtml", "x"]]},
                           [("svc.http.page.index%2Ehtml", "<html>hi</html>")]))
    assert r.outcome == "failed" and r.detail == "turn the server's HTTP service on first, then undo again"
    assert dev(send.state, "SRV1")["procs"]["HttpServer"]["pages"]["index.html"] == "<html>hi</html>"


@needs_node
def test_page_op_that_turns_http_on_first_is_allowed(tmp_path):
    send = NodePT(_http_off(lab_spec()), tmp_path)
    r = PTLab(send).run(op("set_facts", "SRV1", "SRVSER", {"facts": [["svc.http.enabled", True],
                                                                    ["svc.http.page.index%2Ehtml", "<p>new</p>"]]}))
    assert r.outcome == "applied", r.detail
    assert dev(send.state, "SRV1")["procs"]["HttpServer"]["pages"]["index.html"] == "<p>new</p>"


@needs_node
def test_page_op_that_turns_http_off_first_stops_before_the_page(tmp_path):
    send = NodePT(lab_spec(), tmp_path)
    r = PTLab(send).run(op("set_facts", "SRV1", "SRVSER", {"facts": [["svc.http.enabled", False],
                                                                    ["svc.http.page.index%2Ehtml", "<p>new</p>"]]}))
    assert r.outcome == "partial" and "HTTP service on first" in r.detail     # HTTP did go off
    assert dev(send.state, "SRV1")["procs"]["HttpServer"]["pages"]["index.html"] == "<html>hi</html>"


def test_mock_models_the_crash(tmp_path):
    from test_e_mock import NODE
    if NODE is None:
        pytest.skip("node not installed")
    with pytest.raises(AssertionError, match="would have crashed"):
        run_node("ipc.network().getDevice('SRV1').getProcess('HttpServer').getPage('index.html');",
                 _http_off(lab_spec()), str(tmp_path))


@needs_node
def test_hidden_cable_labels_are_not_notes(tmp_path):
    """Measured on PT: 2 empty items at [3,9] per cable in getCanvasNoteIds, ids change on re-cable."""
    spec = lab_spec()
    spec["notes"] = [{"id": "{c%d}" % i, "text": "", "x": 3, "y": 9} for i in range(4)] + \
                    [{"id": "{n1}", "text": "VLAN 10 here", "x": 10, "y": 20}]
    st = PTLab(NodePT(spec, tmp_path)).read_lab()
    assert [(n.id, n.text, n.x, n.y) for n in st.topology.notes] == [("{n1}", "VLAN 10 here", 10, 20)]
    assert st.complete
