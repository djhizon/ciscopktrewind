import pytest

from ciscopktrewind.redact import REDACTED, redact_command


@pytest.mark.parametrize("typed,secret", [
    ("enable secret cisco123", "cisco123"),
    ("ena s cisco123", "cisco123"),
    ("en p 7 0822455D0A16", "0822455D0A16"),
    ("username bob password letmein", "letmein"),
    ("us bob pa letmein", "letmein"),
    ("do enable secret cisco123", "cisco123"),
    ("password cisco", "cisco"),
    ("pass cisco", "cisco"),
    ("snmp-server comm public RO", "public"),
    ("ip ospf authen s3cr3t", "s3cr3t"),
    ("crypto isakmp key sharedkey address 10.0.0.2", "sharedkey"),
    ("no username bob password letmein", "letmein"),
    ("cr isa k SECRET add 10.0.0.2", "SECRET"),
    ("cry isa k SECRET add 10.0.0.2", "SECRET"),
    ("nei 10.0.0.2 pa SECRET", "SECRET"),
    ("neighbor 10.0.0.2 password SECRET", "SECRET"),
    ("neighbor 10.0.0.2 pa 7 SECRET", "SECRET"),
    ("no nei 10.0.0.2 pa SECRET", "SECRET"),
])
def test_typed_secrets_are_hidden(typed, secret):
    out = redact_command(typed)
    assert secret not in out and REDACTED in out


@pytest.mark.parametrize("typed", [
    "interface GigabitEthernet0/1", "shutdown", "conf t", "co t", "show ip int brief",
    "router ospf 1", "network 10.0.0.0 0.0.0.3 area 0", "keepalive 10", "passive-interface g0/0",
    "description key to the lab", "desc password reset desk", "banner motd #key info#",
    "access-list 101 remark secret lab", "service password-encryption", "login",
])
def test_ordinary_commands_are_left_alone(typed):
    assert redact_command(typed) == typed


def test_idempotent():
    once = redact_command("ena s cisco")
    assert redact_command(once) == once
