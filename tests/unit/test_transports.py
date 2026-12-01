import json
from pathlib import Path

import pytest

from ciscopktrewind.plan import plan
from ciscopktrewind.transports import TransportError
from ciscopktrewind.transports.paste import render
from ciscopktrewind.transports.pt import PTTransport

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()


class FakeBridge:
    """Records the JS it's sent and answers with canned replies."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.sent = []

    def __call__(self, js, timeout):
        self.sent.append(js)
        r = self.replies.pop(0)
        return r if r is None or isinstance(r, str) else json.dumps(r)


STATE = {"found": True, "run": R1, "vlans": [[1, "default"], [10, "STAFF"]],
         "model": "2911", "serial": "FTX1", "hostname": "R1"}


def test_read_state():
    s = PTTransport("R1", FakeBridge(STATE)).read_state()
    assert s.identity.model == "2911" and s.config_text == R1
    assert [v.number for v in s.vlans] == [1, 10]


def test_device_without_vlan_manager():
    s = PTTransport("R1", FakeBridge({**STATE, "vlans": None})).read_state()
    assert s.vlans is None


@pytest.mark.parametrize("reply,msg", [
    (None, "did not answer"),
    ("PT_ERROR: TypeError", "reported an error"),
    ("not json", "unreadable"),
    ({"found": False}, "no device"),
    ({**STATE, "run": ""}, "running-config"),
])
def test_failures_are_transport_errors(reply, msg):
    with pytest.raises(TransportError, match=msg):
        PTTransport("R1", FakeBridge(reply)).read_state()


@pytest.mark.parametrize("name", ["R1\nreportResult(1)", "", "x" * 65, "R1\x00"])
def test_unsafe_device_names_are_refused(name):
    with pytest.raises(ValueError):
        PTTransport(name, FakeBridge())


def test_hostile_values_are_escaped_not_executed():
    evil = "R1');reportResult('pwned"
    bridge = FakeBridge({"found": True, "results": [[0, ""]]})
    PTTransport(evil, bridge).apply([("global", "description '); alert('x")])
    js = bridge.sent[0]
    assert json.dumps(evil) in js
    assert "');reportResult('pwned" not in js.replace(json.dumps(evil), "")


def test_apply_reports_statuses_and_stops_at_first_rejection():
    bridge = FakeBridge({"found": True, "results": [[0, ""], [2, "% Invalid input"]]})
    out = PTTransport("R1", bridge).apply([("global", "interface Gi0/9"), ("", "no shutdown"), ("", "x")])
    assert [(r.command, r.status) for r in out] == [("interface Gi0/9", 0), ("no shutdown", 2)]


def test_apply_chunks_long_plans():
    bridge = FakeBridge({"found": True, "results": [[0, ""]] * 2}, {"found": True, "results": [[0, ""]]})
    out = PTTransport("R1", bridge, chunk=2).apply([("global", f"ip route 10.0.{i}.0 255.255.255.0 null0") for i in range(3)])
    assert len(out) == 3 and len(bridge.sent) == 2


def test_the_pt_transport_types_only_what_it_is_given():
    """No implicit `end` (spike 2: it prints CONFIG_I into a student's console)."""
    bridge = FakeBridge({"found": True, "results": [[0, ""], [0, ""]]})
    PTTransport("R1", bridge).apply([("global", "line vty 0 4"), ("", "password 7 0822455D0A16")])
    assert "'end'" not in bridge.sent[0] and '"end"' not in bridge.sent[0]


# --- paste ----------------------------------------------------------------------

def test_paste_text_enters_and_leaves_each_mode():
    broken = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
    text, held = render(plan(broken, R1))
    assert text == "configure terminal\ninterface GigabitEthernet0/1\n no shutdown\n exit\nend\n"
    assert held == 0


def test_paste_block_with_children():
    start = R1.index("ip dhcp pool LAN1")
    block = R1[start:R1.index("!", start)]
    text, _ = render(plan(R1.replace(block, "", 1), R1))
    assert text.splitlines() == ["configure terminal", "ip dhcp pool LAN1",
                                 " network 192.168.1.0 255.255.255.0", " default-router 192.168.1.1", " exit", "end"]


def test_paste_leaves_secrets_out_unless_asked():
    broken = R1.replace(" password 7 0822455D0A16", " password 7 0822404F1A0A")
    text, held = render(plan(broken, R1))
    assert "0822455D0A16" not in text and held == 1
    text, held = render(plan(broken, R1), show_secrets=True)
    assert " password 7 0822455D0A16" in text and held == 0
