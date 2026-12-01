"""Fix group redact-model: secrets that slipped through redact / redact_command / reprs."""

import pytest

from ciscopktrewind.model import ConfigNode, RestorePlan, Step
from ciscopktrewind.redact import find_secrets, redact, redact_command

SECRET = "Zq9Secret"


@pytest.mark.parametrize("line", [
    " standby authentication " + SECRET,
    " standby authentication text " + SECRET,
    " standby 1 authentication " + SECRET,
    " glbp 1 authentication text " + SECRET,
    " vrrp 1 authentication text " + SECRET,
    " ip nhrp authentication " + SECRET,
    " ipv6 ospf authentication ipsec spi 256 sha1 " + SECRET,
    " area 0 authentication ipsec spi 300 sha1 " + SECRET,
    " server-private 10.1.1.1 key 7 " + SECRET,
    " path ftp://admin:" + SECRET + "@10.0.0.1/r1",
    " enrollment url http://u:" + SECRET + "@host",
    " area-password " + SECRET,
    " domain-password " + SECRET,
    "snmp-server host 10.1.1.1 vrf M version 2c " + SECRET,
])
def test_config_text_secret_hidden(line):
    assert SECRET not in redact(line)
    assert SECRET in find_secrets(line)[0] or any(SECRET in s for s in find_secrets(line))


@pytest.mark.parametrize("line", [
    "snmp-server host 10.1.1.1 vers 2c " + SECRET,
    "snmp-server host 10.1.1.1 trap " + SECRET,
    "snmp-server host 10.1.1.1 inform version 2c " + SECRET,
    "snmp-server host 10.1.1.1 vrf M version 2c " + SECRET,
    "ppp chap p " + SECRET,
    "ppp pap sent-username R1 p " + SECRET,
    "ip ospf message-digest-key 1 m " + SECRET,
    "standby 1 au " + SECRET,
    "radius-server k " + SECRET,
    "k " + SECRET,
    "snmp-server ho 10.1.1.1 " + SECRET,
    "copy ftp://u:" + SECRET + "@1.1.1.1/x startup-config",
])
def test_typed_command_secret_hidden(line):
    assert SECRET not in redact_command(line)


def test_typed_command_keeps_innocent_text():
    assert redact_command("copy ftp://u:pw@1.1.1.1/x startup-config").endswith("@1.1.1.1/x startup-config")
    assert redact("tunnel key 100") == "tunnel key 100"
    assert redact("crypto key generate rsa") == "crypto key generate rsa"
    assert redact("key chain K1") == "key chain K1"
    assert redact("policy-map P\n class C\n  shape average 1000") == "policy-map P\n class C\n  shape average 1000"
    assert redact("snmp-server host 10.1.1.1 public") == "snmp-server host 10.1.1.1 <redacted>"


def test_model_reprs_hide_text():
    s = Step(3, (), "enable secret 5 " + SECRET, (ConfigNode("password " + SECRET),))
    plan = RestorePlan((s,), "a", "b")
    assert SECRET not in repr(plan)
    assert SECRET not in repr(ConfigNode("password " + SECRET))


@pytest.mark.parametrize("line", [
    "ppp ch pa", "ppp ch p", "ppp pa sent-username R1 p", "ip os me 1 md", "standby 1 a",
    "sn ho 1.1.1.1", "server-private 10.1.1.1 k", "cry isa k", "snmp-server user U G v3 au sh",
    "ipv6 ospf au ipsec spi 256 sh", "glbp 1 au te", "vrrp 1 au te", "ip nhrp au",
    "area-password", "domain-password",
])
def test_typed_short_forms_hidden(line):
    out = redact_command(line + " " + SECRET + " add 0.0.0.0")
    assert SECRET not in out
