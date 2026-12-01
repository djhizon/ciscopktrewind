"""Package B (0.3): redaction fails closed (defect 15). Corpus-style: every line is how
it appears in a running-config, or in a printed plan step (unindented)."""

import pytest

from ciscopktrewind.redact import REDACTED, find_secrets, redact, redact_command

# (line, secret that must disappear, text that must stay)
CASES = [
    # `key` with no indentation (plan steps print it that way), any spacing and case
    ("key radkey", "radkey", "key "),
    ("key 7 0822455D0A16", "0822455D0A16", "key 7 "),
    ("KEY  Mixed", "Mixed", "KEY  "),
    ("no key oldkey", "oldkey", "no key "),
    ("key config-key password-encrypt masterkey", "masterkey", "key config-key password-encrypt "),
    # named rules added in 0.3
    ("ip ftp password ftppass", "ftppass", "ip ftp password "),
    ("ip ftp password 7 0822455D0A16", "0822455D0A16", "ip ftp password 7 "),
    ("no ip ftp password ftppass", "ftppass", "no ip ftp password "),
    ("enable algorithm-type sha256 secret shasecret", "shasecret", "enable algorithm-type sha256 secret "),
    ("enable algorithm-type scrypt secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM",
     "$9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM", "enable algorithm-type scrypt secret 9 "),
    # listed in the plan; already covered by 0.2 rules, kept here as the corpus
    ("snmp-server community labcomm RW", "labcomm", " RW"),
    ("snmp-server community labcomm", "labcomm", "snmp-server community "),
    ("username admin privilege 15 secret adminsecret", "adminsecret", "username admin privilege 15 secret "),
    ("username admin privilege 15 password 0 adminpass", "adminpass", "username admin privilege 15 password 0 "),
    ("username admin algorithm-type scrypt secret scryptpw", "scryptpw", "username admin algorithm-type scrypt "),
    ("crypto isakmp key vpnkey address 203.0.113.2", "vpnkey", " address 203.0.113.2"),
    ("crypto isakmp key 6 vpnkey6 address 0.0.0.0 0.0.0.0", "vpnkey6", " address 0.0.0.0"),
    ("wpa-psk ascii wifipass", "wifipass", "wpa-psk ascii "),
    (" wpa-psk ascii 0 wifi pass phrase", "wifi pass phrase", " wpa-psk ascii 0 "),
    # SNMPv3 users: auth and priv secrets
    ("snmp-server user u1 g1 v3 auth sha authpass priv aes 128 privpass", "authpass priv aes 128 privpass",
     "snmp-server user u1 g1 v3 auth sha "),
    ("snmp-server user u1 g1 v3 encrypted auth md5 0xAB12 priv des 0xCD34", "0xAB12 priv des 0xCD34",
     "snmp-server user u1 g1 v3 encrypted auth md5 "),
    ("no snmp-server user u1 g1 remote 10.0.0.9 v3 auth sha authpw", "authpw", "no snmp-server user u1 g1 "),
    # fallback words `sha` and `priv <alg>` (an unknown line shaped like SNMPv3)
    ("some-snmp-thing auth sha shapw", "shapw", "some-snmp-thing auth sha "),
    ("some-snmp-thing priv aes 256 privpw", "privpw", "some-snmp-thing priv aes 256 "),
    # fallback: unknown syntax with a sensitive word loses everything after it
    ("snmp-server user u1 g1 v3 auth md5 authpass priv des privpass", "authpass priv des privpass",
     "snmp-server user u1 g1 v3 auth md5 "),
    ("ip rip authentication key-chain md5 chainpw", "chainpw", "ip rip authentication key-chain md5 "),
    (" ip authentication key-string ripkey", "ripkey", " ip authentication key-string "),
    ("some-new-feature secret 0 newsecret", "0 newsecret", "some-new-feature secret "),
    ("wireless-profile x pre-shared-key presharedvalue", "presharedvalue", "wireless-profile x pre-shared-key "),
    ("dot1x credentials c1 password dotpw", "dotpw", "dot1x credentials c1 password "),
    ("aaa x community ccc", "ccc", "aaa x community "),
    (" eigrp x authentication-key ek", "ek", " eigrp x authentication-key "),
    ("Feature PASSWORD UpperSecret", "UpperSecret", "Feature PASSWORD "),
]


@pytest.mark.parametrize("line,secret,kept", CASES, ids=[c[0].strip()[:36] for c in CASES])
def test_secret_is_hidden(line, secret, kept):
    out = redact(line)
    assert secret not in out, out
    assert kept in out and REDACTED in out
    assert redact(out) == out                                # idempotent
    assert find_secrets(out) == []
    assert any(secret in s for s in find_secrets(line))


@pytest.mark.parametrize("line", [
    # free text is not a secret field
    " description password reset desk",
    "description secret project",
    "access-list 101 remark md5 note for the secret lab",
    " remark key-string goes here",
    # feature switches and names
    "password encryption aes",
    "service password-encryption",
    "key chain RIPKEYS",
    " key chain RIPKEYS",
    "key 1",
    " key 1",
    "no key 2",
    # the keyword is the last word: nothing after it to hide
    " ip rip authentication mode md5",
    " ip ospf authentication message-digest",
    "aaa authentication login default local",
    "security passwords min-length 8",
    "no service password-recovery",
    # key-chain names and route-map community lists are not secrets
    " standby 1 authentication md5 key-chain HSRPCHAIN",
    " ip authentication mode eigrp 1 md5",
    " set community 100:1 additive",
    " match community CLIST",
    "no set community 100:1",
    "snmp-server group G1 v3 priv",
    "snmp-server group G1 v3 priv read V1",
    " hash sha",
    # not a command at all (prose, markdown): the fallback leaves it alone
    "**Secrets:** the only one is `password 7 xxx` in R1's vty",
    "| `x` | Router with `password 7` on vty |",
    "",
])
def test_lookalikes_and_free_text_are_left_alone(line):
    assert redact(line) == line
    assert find_secrets(line) == []


def test_banner_body_is_free_text():
    text = "banner motd ^C\nThe wifi password is on the board\nsecret door code 1234\n^C\nhostname R1\n"
    assert redact(text) == text


def test_unclosed_banner_still_fails_closed_through_the_fallback():
    text = "banner motd ^CNever closed\nsome-feature secret leaked\n"
    assert "leaked" not in redact(text)


def test_multiline_config_mixed():
    text = ("hostname R1\n"
            "radius server RAD1\n"
            " address ipv4 10.0.0.5 auth-port 1812\n"
            " key radiuskey\n"
            "key radiuskey2\n"
            "ip ftp username bob\n"
            "ip ftp password ftppw\n"
            "interface Gi0/0\n"
            " description password desk\n")
    out = redact(text)
    for s in ("radiuskey", "radiuskey2", "ftppw"):
        assert s not in out
    assert "ip ftp username bob" in out and " description password desk" in out
    assert out.count("\n") == text.count("\n")


@pytest.mark.parametrize("typed,secret", [
    ("ip ftp password ftppass", "ftppass"),
    ("enable algorithm-type sha256 secret shasecret", "shasecret"),
    ("key radkey", "radkey"),
    ("snmp-server user u1 g1 v3 auth md5 authpass", "authpass"),
])
def test_typed_commands_are_hidden_too(typed, secret):
    out = redact_command(typed)
    assert secret not in out and REDACTED in out


@pytest.mark.parametrize("typed", ["desc password reset desk", "access-list 101 remark secret lab"])
def test_typed_free_text_is_left_alone(typed):
    assert redact_command(typed) == typed


@pytest.mark.parametrize("typed,secret", [
    ("tacacs-server ke cisco", "cisco"),
    ("ke cisco", "cisco"),
    ("radius-server key 7 0822455D0A16", "0822455D0A16"),
    ("snmp-server user u1 g1 v3 auth sha authpass priv aes 128 privpass", "privpass"),
    ("snmp-server comm public RO", "public"),
])
def test_typed_key_abbreviations_and_snmpv3(typed, secret):
    out = redact_command(typed)
    assert secret not in out and REDACTED in out


@pytest.mark.parametrize("typed", [
    "key chain RIPKEYS", "ke ch RIPKEYS", "standby 1 authentication md5 key-chain HSRPCHAIN",
    "standby 1 auth md5 key-c HSRPCHAIN", "set community 100:1 additive", "set comm 100:1",
    "match community CLIST", "mat comm CLIST", "keepalive 10",
])
def test_typed_names_and_lists_are_left_alone(typed):
    assert redact_command(typed) == typed


@pytest.mark.parametrize("line", ["enable secret: class", "console password: cisco",
                                  "R1 enable secret: class, vty password: cisco"])
def test_secret_followed_by_punctuation_is_hidden(line):
    out = redact(line)
    assert "class" not in out and "cisco" not in out
