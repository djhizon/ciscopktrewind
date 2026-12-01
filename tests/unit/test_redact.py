import hashlib
from pathlib import Path

import pytest

from ciscopktrewind.redact import REDACTED, find_secrets, redact

CASES = [
    # (line, secret that must disappear, what must stay)
    (" password 7 0822455D0A16", "0822455D0A16", " password 7 "),
    (" password cisco", "cisco", " password "),
    ("enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "enable secret 5 "),
    ("enable secret class", "class", "enable secret "),
    ("enable password 7 0822455D0A16", "0822455D0A16", "enable password 7 "),
    ("username admin privilege 15 secret 9 $9$abc$def", "$9$abc$def", "username admin privilege 15 secret 9 "),
    ("username admin password 0 letmein", "letmein", "username admin password 0 "),
    ("snmp-server community public RO", "public", "snmp-server community "),
    (" ip ospf authentication-key s3cr3t", "s3cr3t", " ip ospf authentication-key "),
    (" ip ospf message-digest-key 1 md5 s3cr3t", "s3cr3t", " ip ospf message-digest-key 1 md5 "),
    ("crypto isakmp key sharedkey address 10.0.0.2", "sharedkey", " address 10.0.0.2"),
    ("tacacs-server key tackey", "tackey", "tacacs-server key "),
    ("radius-server key radkey", "radkey", "radius-server key "),
    (" key-string chainkey", "chainkey", " key-string "),
    (" authentication wpa-psk ascii wifipass", "wifipass", " authentication wpa-psk ascii "),
    (" ppp chap password chappass", "chappass", " ppp chap password "),
]


@pytest.mark.parametrize("line,secret,kept", CASES, ids=[c[0].strip()[:30] for c in CASES])
def test_secret_is_removed_and_the_rest_kept(line, secret, kept):
    out = redact(line)
    assert secret not in out
    assert kept in out
    assert REDACTED in out
    assert find_secrets(line) == [secret]


def test_non_secret_lines_are_untouched():
    text = "hostname R1\ninterface Gi0/0\n description password reset desk\n no shutdown\nlogin\n"
    assert redact(text) == text
    assert find_secrets(text) == []


def test_redaction_is_idempotent():
    text = "\n".join(line for line, _, _ in CASES)
    once = redact(text)
    assert redact(once) == once
    assert find_secrets(once) == []


def test_banner_text_is_not_mistaken_for_config():
    text = "banner motd ^CThe password is on the whiteboard^C\nhostname R1\n"
    assert redact(text) == text


def test_real_capture():
    r1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
    out = redact(r1)
    assert "0822455D0A16" not in out
    assert out.count("\n") == r1.count("\n")


def test_corpus_has_only_allowlisted_lab_secrets():
    """CI guard: a real credential must never land in corpus/. Lab values are listed,
    with a reason, in corpus/allowed-secrets.txt."""
    root = Path(__file__).resolve().parents[2] / "corpus"
    allowed = {
        ln.split("#", 1)[0].strip()
        for ln in (root / "allowed-secrets.txt").read_text().splitlines()
        if ln.split("#", 1)[0].strip()
    }
    problems = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.name == "allowed-secrets.txt":
            continue
        # Line by line, so a banner can't hide anything (stricter than redact()).
        for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            for s in find_secrets(line):
                if s not in allowed:
                    # Never print the value: CI logs are often public.
                    problems.append(f"{p.relative_to(root)}:{n} sha256:{hashlib.sha256(s.encode()).hexdigest()[:8]}")
    assert not problems, "unlisted secrets in corpus: " + ", ".join(problems)


# --- review findings (2026-12-01) ------------------------------------------------

MORE = [
    # options between keyword and value
    ("enable secret level 15 5 $1$abc$xyz", "$1$abc$xyz"),
    ("enable password level 15 7 0822455D0A16", "0822455D0A16"),
    # type-0 passwords may contain spaces: everything after the keyword goes
    (" password my lab phrase", "lab phrase"),
    # spacing and case
    (" password  cisco", "cisco"),
    ("Enable Secret 5 $1$CaSe$x", "$1$CaSe$x"),
    ("\tpassword tabbed", "tabbed"),
    # host-scoped keys and communities
    ("tacacs-server host 1.2.3.4 key K3Y", "K3Y"),
    ("radius-server host 1.2.3.4 auth-port 1812 key 7 0822455D0A16", "0822455D0A16"),
    (" key 7 0822455D0A16", "0822455D0A16"),
    (" key servkey", "servkey"),
    (" neighbor 1.2.3.4 password 7 0822455D0A16", "0822455D0A16"),
    (" area 0 virtual-link 2.2.2.2 authentication-key vlkey", "vlkey"),
    (" area 0 virtual-link 2.2.2.2 message-digest-key 1 md5 vlmd5", "vlmd5"),
    ("snmp-server host 1.2.3.4 version 2c public", "public"),
    ("snmp-server host 1.2.3.4 traps public", "public"),
    (" ppp pap sent-username u1 password 0 pappass", "pappass"),
    ("ntp authentication-key 1 md5 ntpsecret 7", "ntpsecret"),
    (" standby 1 authentication md5 key-string hsrpkey", "hsrpkey"),
    (" standby 1 authentication hsrptext", "hsrptext"),
    (" pre-shared-key local psk1", "psk1"),
    (" authentication wpa-psk hex 0 abcdef0123", "abcdef0123"),
    # negations carry the secret too
    ("no snmp-server community public RO", "public"),
    ("no username bob password 0 bobpw", "bobpw"),
]


@pytest.mark.parametrize("line,secret", MORE, ids=[m[0].strip()[:34] for m in MORE])
def test_more_secret_syntaxes(line, secret):
    out = redact(line)
    assert secret not in out, out
    assert REDACTED in out
    assert redact(out) == out


@pytest.mark.parametrize("line", [
    "password encryption aes",            # a feature switch, not a secret
    "service password-encryption",
    "key chain RIPKEYS",                  # a name
    " key 1",                             # a key id under a key chain
    "crypto key generate rsa modulus 2048",
    " description key to the server room is with IT",
])
def test_lookalikes_are_left_alone(line):
    assert redact(line) == line


def test_banner_with_extra_spaces_still_ends_where_ios_ends_it():
    text = "banner motd  ^CHi^C\nenable secret 5 $1$LEAK$x\nhostname R1\n"
    assert "$1$LEAK$x" not in redact(text)


def test_unclosed_banner_fails_closed():
    text = "banner motd ^CNever closed\nenable secret 5 $1$LEAK$x\n"
    assert "$1$LEAK$x" not in redact(text)
