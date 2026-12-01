"""Hide secrets in config text before it's shown, exported or sent anywhere.

Snapshots are stored raw: a restore has to type the real `password 7 ...` or
`enable secret 5 ...` back. Everything that leaves the store for a person or a
tool (history, diffs, exports, MCP replies) goes through `redact` first.

Type-7 "encryption" is reversible and type 5/8/9 hashes can be cracked offline,
so all of them count as secrets, not just plaintext. Values that may contain
spaces (type-0 passwords, keys) are hidden to the end of the line.

Rules of thumb that keep this safe:
- any spacing, any case, and a leading `no` / `default` (negations carry the value);
- banner text is not config, but a banner that never closes fails closed: its
  lines are checked like config.
"""

from __future__ import annotations

import re

from .parse import banner_start

REDACTED = "<redacted>"

_NEG = r"^(?P<pre>\s*(?:(?:no|default)\s+)?"
_T = r"(?:\d\s+)?"                                   # optional IOS type number before a value
_EOL = r")(?P<secret>\S.*?)(?P<post>\s*)$"           # value runs to the end of the line
_TOKEN = r")(?P<secret>\S+)(?P<post>.*)$"            # value is one word; options may follow

_RULES = [
    # enable secret/password [level N] [type] VALUE
    _NEG + r"enable\s+(?:secret|password)\s+(?:level\s+\d+\s+)?" + _T + _EOL,
    # password [type] VALUE  (not `password encryption aes`, a feature switch)
    _NEG + r"password\s+" + _T + r")(?P<secret>(?!encryption\b)\S.*?)(?P<post>\s*)$",
    # username NAME [options] password|secret [type] VALUE
    _NEG + r"username\s+\S+\s+(?:.*?\s)?(?:password|secret)\s+" + _T + _EOL,
    # SNMP
    _NEG + r"snmp-server\s+community\s+" + _TOKEN,
    _NEG + r"snmp-server\s+host\s+\S+\s+(?:(?:informs|traps)\s+)?(?:version\s+(?:1|2c|3\s+\S+)\s+)?" + _TOKEN,
    # OSPF
    _NEG + r"ip\s+ospf\s+authentication-key\s+" + _T + _EOL,
    _NEG + r"ip\s+ospf\s+message-digest-key\s+\d+\s+md5\s+" + _T + _EOL,
    _NEG + r"area\s+\S+\s+virtual-link\s+\S+\s+(?:.*?\s)?"
           r"(?:authentication-key\s+|message-digest-key\s+\d+\s+md5\s+)" + _T + _EOL,
    # BGP neighbours
    _NEG + r"neighbor\s+\S+\s+password\s+" + _T + _EOL,
    # AAA servers: global, per-host, and `key` inside a `radius server` / `tacacs server` block
    _NEG + r"(?:tacacs|radius)-server\s+(?:host\s+\S+\s+(?:.*?\s)?)?key\s+" + _T + _EOL,
    r"^(?P<pre>\s+(?:(?:no|default)\s+)?key\s+" + _T + r")(?P<secret>(?!\d+\s*$)\S.*?)(?P<post>\s*)$",
    # key chains, HSRP
    _NEG + r"key-string\s+" + _T + _EOL,
    _NEG + r"standby\s+\d+\s+authentication\s+(?:md5\s+key-string\s+" + _T + r"|text\s+)?"
           r")(?P<secret>(?!md5\b)\S.*?)(?P<post>\s*)$",
    # VPN and wireless
    _NEG + r"crypto\s+isakmp\s+key\s+" + _T + _TOKEN,
    _NEG + r"pre-shared-key\s+(?:(?:local|remote)\s+)?" + _T + _EOL,
    _NEG + r"(?:authentication\s+)?wpa-psk\s+(?:ascii|hex)\s+" + _T + _EOL,
    # PPP
    _NEG + r"ppp\s+chap\s+password\s+" + _T + _EOL,
    _NEG + r"ppp\s+pap\s+sent-username\s+\S+\s+password\s+" + _T + _EOL,
    # NTP: `ntp authentication-key N md5 VALUE [type]`
    _NEG + r"ntp\s+authentication-key\s+\d+\s+md5\s+" + _TOKEN,
]
_PATTERNS = [re.compile(r, re.IGNORECASE) for r in _RULES]


def _banner_lines(lines: list[str]) -> set[int]:
    """Indexes of lines inside a banner that properly closes."""
    inside: set[int] = set()
    i = 0
    while i < len(lines):
        start = banner_start(lines[i].strip())
        if start is None:
            i += 1
            continue
        delim, body = start
        if delim in body:
            inside.add(i)
            i += 1
            continue
        end = next((j for j in range(i + 1, len(lines)) if delim in lines[j]), None)
        if end is None:            # never closes: fail closed, treat the rest as config
            i += 1
            continue
        inside.update(range(i, end + 1))
        i = end + 1
    return inside


def _match(line: str):
    for pat in _PATTERNS:
        m = pat.match(line)
        if m and m.group("secret").strip() != REDACTED:
            return m
    return None


def _scan(text: str):
    raws = text.splitlines(keepends=True)
    lines = [r.rstrip("\r\n") for r in raws]
    banner = _banner_lines(lines)
    for i, (raw, line) in enumerate(zip(raws, lines)):
        yield line, raw[len(line):], (None if i in banner else _match(line))


def redact(text: str) -> str:
    return "".join(
        (m.group("pre") + REDACTED + m.group("post") if m else line) + nl
        for line, nl, m in _scan(text)
    )


def find_secrets(text: str) -> list[str]:
    """The secret values in `text`, in order (for checks; never print them)."""
    return [m.group("secret") for _, _, m in _scan(text) if m]
