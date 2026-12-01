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
  lines are checked like config;
- fail closed (0.3, defect 15): a line the rules don't know that still has a word
  like `password`, `secret` or `md5` in it loses everything after that word, unless
  the line is free text (`description`, `remark`, a banner body).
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
    # enable algorithm-type sha256|scrypt secret VALUE  (0.3)
    _NEG + r"enable\s+algorithm-type\s+\S+\s+secret\s+" + _T + _EOL,
    # ip ftp password [type] VALUE  (0.3)
    _NEG + r"ip\s+ftp\s+password\s+" + _T + _EOL,
    # password [type] VALUE  (not `password encryption aes`, a feature switch)
    _NEG + r"password\s+" + _T + r")(?P<secret>(?!encryption\b)\S.*?)(?P<post>\s*)$",
    # username NAME [options] password|secret [type] VALUE
    _NEG + r"username\s+\S+\s+(?:.*?\s)?(?:password|secret)\s+" + _T + _EOL,
    # SNMP
    _NEG + r"snmp-server\s+community\s+" + _TOKEN,
    # a first word that could be an abbreviated keyword (`vers`, `trap`, `vrf M`) is not the
    # community: the generic rule below hides everything after the host instead
    _NEG + r"snmp-server\s+host\s+\S+\s+(?:(?:informs|traps)\s+)?(?:version\s+(?:1|2c|3\s+\S+)\s+)?"
           r"(?![vit]\S*\s)" + _TOKEN,
    _NEG + r"snmp-server\s+host\s+\S+\s+(?!.*<redacted>)" + _EOL,
    # SNMPv3 users: `snmp-server user U G [remote ..] v3 [encrypted] auth md5|sha AUTH [priv ALG [N] PRIV]`
    # (0.3): everything after the auth algorithm goes, both secrets included
    _NEG + r"snmp-server\s+user\s+\S+\s+\S+\s+(?:.*?\s)?auth\s+(?:md5|sha\S*)\s+" + _EOL,
    # OSPF
    _NEG + r"ip\s+ospf\s+authentication-key\s+" + _T + _EOL,
    _NEG + r"ip\s+ospf\s+message-digest-key\s+\d+\s+md5\s+" + _T + _EOL,
    _NEG + r"area\s+\S+\s+virtual-link\s+\S+\s+(?:.*?\s)?"
           r"(?:authentication-key\s+|message-digest-key\s+\d+\s+md5\s+)" + _T + _EOL,
    # BGP neighbours
    _NEG + r"neighbor\s+\S+\s+password\s+" + _T + _EOL,
    # AAA servers: global, per-host, and `key` inside a `radius server` / `tacacs server` block
    _NEG + r"(?:tacacs|radius)-server\s+(?:host\s+\S+\s+(?:.*?\s)?)?key\s+" + _T + _EOL,
    # (0.3: any indentation, none included: steps of a plan are printed unindented.
    # `key chain NAME` and a bare key number are not secrets.)
    r"^(?P<pre>\s*(?:(?:no|default)\s+)?key\s+" + _T
    + r")(?P<secret>(?!\d+\s*$)(?!chain\b)(?!config-key\b)\S.*?)(?P<post>\s*)$",
    # key config-key password-encrypt VALUE  (the master key for type-6 passwords)
    _NEG + r"key\s+config-key\s+(?:password-encrypt\s+)?" + _EOL,
    # key chains, HSRP
    _NEG + r"key-string\s+" + _T + _EOL,
    _NEG + r"standby\s+(?:\d+\s+)?authentication\s+(?:md5\s+key-string\s+" + _T + r"|text\s+)?"
           r")(?P<secret>(?!md5\b)\S.*?)(?P<post>\s*)$",
    # NHRP network key
    _NEG + r"ip\s+nhrp\s+authentication\s+" + _EOL,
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


# Fail-closed fallback: whole words (any case) after which the rest of a line is hidden.
_FALLBACK = frozenset({"password", "secret", "key-string", "community", "pre-shared-key", "md5",
                       "authentication-key", "sha", "priv", "key", "text"})
_SHA_N = re.compile(r"sha\d+\Z")                   # sha1, sha256 ...
_KEY_NOT_SECRET = frozenset({"chain", "config-key", "generate", "zeroize", "pubkey-chain", "export",
                             "import", "decrypt", "encrypt", "storage", "mypubkey", "key-chain"})
_URL_CRED = re.compile(r"(?P<head>[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]*:)(?P<pw>\S+)@")


def _hide_url_passwords(line: str) -> str:
    """`scheme://user:PASS@host` -> `scheme://user:<redacted>@host`, on any line."""
    return _URL_CRED.sub(lambda m: m.group("head") + REDACTED + "@", line)


def _url_passwords(line: str) -> list[str]:
    return [m.group("pw") for m in _URL_CRED.finditer(line) if m.group("pw") != REDACTED]
_PRIV_ALG = frozenset({"des", "3des", "aes"})
_FREE_TEXT = frozenset({"description", "remark"})
_WORD = re.compile(r"\S+")


class _Fallback:
    """Quacks like the re.Match the rules return: groups pre, secret, post."""

    def __init__(self, line: str, start: int, end: int):
        self._g = {"pre": line[:start], "secret": line[start:end], "post": line[end:]}

    def group(self, name: str) -> str:
        return self._g[name]


_COMMAND_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_-]*\Z")


def _first_word(words) -> str:
    """The command word, after a leading `no` / `default`."""
    low = [w.group().lower() for w in words[:2]]
    return low[1] if len(low) > 1 and low[0] in ("no", "default") else (low[0] if low else "")


def _fallback(line: str):
    words = list(_WORD.finditer(line))
    if not words or not _COMMAND_WORD.match(words[0].group()):
        return None                                         # not a command (prose, markdown, a table)
    for i, w in enumerate(words):
        word = w.group().lower().rstrip(":,;=")             # "secret:" in notes and prose is still "secret"
        if word in _FREE_TEXT or (i == 0 and word == "banner"):
            return None                                     # free text from here on
        prev = words[i - 1].group().lower() if i else ""
        if i + 1 >= len(words):
            continue
        sensitive = (word in _FALLBACK or _SHA_N.match(word) is not None
                     or (word.endswith("-password") and len(word) > 9))
        if not sensitive:
            continue
        if word == "text" and prev != "authentication":
            continue                                        # only `authentication text KEY`
        if word == "key" and (i == 0 or prev in ("tunnel", "crypto", "no", "default")):
            continue                                        # line-start `key` has its own rule
        nxt = words[i + 1].group().lower()
        if word == "key" and nxt in _KEY_NOT_SECRET:
            continue
        if word == "password" and nxt == "encryption":
            continue                                        # `password encryption aes`: a feature switch
        if nxt == "key-chain":
            continue                                        # `... md5 key-chain NAME`: a name, not a secret
        if word == "community" and _first_word(words) in ("set", "match"):
            continue                                        # route-map community lists
        j = i + 1
        if word == "priv":                                  # `priv aes 128 SECRET`; anything else isn't one
            if nxt not in _PRIV_ALG:
                continue
            j += 1
            if j < len(words) and words[j].group().isdigit():
                j += 1
            if j >= len(words):
                continue
        start, end = words[j].start(), words[-1].end()
        if REDACTED in line[start:end]:
            return None                                     # a rule already hid the value
        return _Fallback(line, start, end)
    return None


def _match(line: str, fallback: bool = True):
    for pat in _PATTERNS:
        m = pat.match(line)
        if m and m.group("secret").strip() != REDACTED:
            return m
    return _fallback(line) if fallback else None


def _scan(text: str, fallback: bool = True):
    """(line with URL passwords hidden, newline, match on that line or None, URL passwords)."""
    raws = text.splitlines(keepends=True)
    lines = [r.rstrip("\r\n") for r in raws]
    banner = _banner_lines(lines)
    for i, (raw, line) in enumerate(zip(raws, lines)):
        if i in banner:
            yield line, raw[len(line):], None, []
            continue
        clean = _hide_url_passwords(line)
        yield clean, raw[len(line):], _match(clean, fallback), _url_passwords(line)


def _apply(text: str, fallback: bool) -> str:
    return "".join(
        (m.group("pre") + REDACTED + m.group("post") if m else line) + nl
        for line, nl, m, _ in _scan(text, fallback)
    )


def redact(text: str) -> str:
    return _apply(text, True)


def find_secrets(text: str) -> list[str]:
    """The secret values in `text`, in order (for checks; never print them)."""
    out: list[str] = []
    for _, _, m, urls in _scan(text):
        out.extend(urls)
        if m:
            out.append(m.group("secret"))
    return out


# --- commands as a student types them (for the CLI session log) ----------------------
#
# A typed line may be abbreviated (`ena s cisco`), prefixed with `do`, or carry the
# secret after a keyword the full-form rules above wouldn't see. This pass fails
# closed: once a token looks like a sensitive keyword, everything after it is hidden.

_SENSITIVE = ("password", "secret", "key-string", "authentication-key", "community", "pre-shared-key",
              "wpa-psk", "md5")


def _pre(t: str, word: str, n: int = 1) -> bool:
    return len(t) >= n and word.startswith(t)


def _short_form_cut(low: list[str]):
    """Index where the hidden part starts, for short forms (1-2 characters) that are only
    unambiguous in a known position; None if no such position matches."""
    n = len(low)
    base = 1 if n > 1 and low[0] in ("no", "default") else 0
    first = low[base] if low else ""
    if _pre(first, "ppp", 2):
        for i in range(base + 1, n - 1):
            if _pre(low[i], "password") and any(_pre(t, "chap", 2) or _pre(t, "pap", 2) for t in low[base + 1:i]):
                return i + 1
    if _pre(first, "ip", 2) or first == "ipv6":
        for i in range(base + 1, n):
            if _pre(low[i], "message-digest-key", 2) and i + 2 < n and _pre(low[i + 2], "md5"):
                return i + 3
    if _pre(first, "standby", 3) or _pre(first, "glbp", 3) or _pre(first, "vrrp", 2):
        for i in range(base + 1, n - 1):
            if _pre(low[i], "authentication"):
                rest = low[i + 1:i + 3]
                if rest and rest[0] == "md5":
                    rest = rest[1:]
                if rest and _pre(rest[0], "key-chain", 5):
                    return -1                               # a key-chain name, not a secret
                return i + 1
    if first in ("ip", "ipv6") or _pre(first, "ip", 2):
        for i in range(base + 1, n - 2):
            if _pre(low[i], "nhrp", 2) and _pre(low[i + 1], "authentication"):
                return i + 2
    for i in range(base + 1, n - 2):
        if low[i] == "spi" or (len(low[i]) == 2 and "spi".startswith(low[i]) and low[i + 1].isdigit()):
            return i + 3                                    # ipsec spi N ALG KEY...
    if _pre(first, "crypto", 2):
        for i in range(base + 2, n - 1):
            if _pre(low[i], "key") and _pre(low[i - 1], "isakmp", 2):
                return i + 1
    if _pre(first, "neighbor", 3) or _pre(first, "neighbour", 3):
        for i in range(base + 2, n - 1):
            if _pre(low[i], "password", 2):
                return i + 1                                # neighbor ADDR password [type] VALUE
    if _pre(first, "snmp-server", 2) and base + 1 < n and _pre(low[base + 1], "user", 1):
        for i in range(base + 2, n - 1):
            if _pre(low[i], "authentication", 2):
                return i + 2                                # auth ALG KEY (also hides priv)
    if (_pre(first, "radius-server", 3) or _pre(first, "tacacs-server", 3)
            or _pre(first, "server-private", 3)):
        for i in range(base + 1, n - 1):
            if _pre(low[i], "key"):
                return i + 1
    if _pre(first, "snmp-server", 2) and n - base >= 4 and _pre(low[base + 1], "host"):
        return base + 3                                     # snmp-server ho ADDR <community and options>
    if base == 0 and low and low[0] == "k" and n >= 2:
        return 1                                            # `k VALUE` in a key chain's key mode
    return None


def redact_command(text: str) -> str:
    """A single typed command, with any secret hidden."""
    body = _hide_url_passwords(text.strip())
    lead = text[: len(text) - len(text.lstrip())]
    if body.lower().startswith("do "):
        return lead + "do " + redact_command(body[3:]).lstrip()
    # Full-form rules only: the fallback below is this function's own, and it knows
    # abbreviations (`desc password reset` is free text; `ena s x` is a secret).
    full = _apply(body, False)
    if full != body:
        return lead + full
    tokens = body.split()
    low = [t.lower() for t in tokens]
    if low and len(low[0]) >= 3 and any(w.startswith(low[0]) for w in ("description", "banner", "remark")):
        return lead + body                                  # free text, not a secret field
    cut = _short_form_cut(low)
    if cut == -1:
        return lead + body
    if cut is not None:
        pass
    elif len(tokens) >= 3 and len(low[0]) >= 2 and "enable".startswith(low[0]) and \
            (("secret".startswith(low[1]) or "password".startswith(low[1])) and low[1]):
        cut = 2                                             # ena s cisco / en p 7 xxx
    elif len(tokens) >= 3 and len(low[0]) >= 2 and "username".startswith(low[0]):
        cut = 2                                             # us bob pa cisco: keep the name only
    else:
        first = low[1] if len(low) > 1 and low[0] in ("no", "default") else low[0]
        route_map = first == "set" or (len(first) >= 3 and "match".startswith(first))
        for i, t in enumerate(low):
            if len(t) >= 3 and any(w.startswith(t) for w in ("description", "remark")):
                break                                       # the rest of the line is free text
            nxt = low[i + 1] if i + 1 < len(low) else ""
            if len(t) >= 2 and "key".startswith(t):        # key / ke ...
                if len(nxt) >= 2 and "chain".startswith(nxt):
                    break                                   # `key chain NAME`: a name
                cut = i + 1
                break
            if (len(t) > 9 and t.endswith("-password")) or t in ("sha", "text") or _SHA_N.match(t) \
                    or (len(t) >= 3 and any(k.startswith(t) for k in _SENSITIVE)):
                rest = low[i + 1:i + 3]
                if rest and rest[0] == "md5":
                    rest = rest[1:]
                if rest and len(rest[0]) >= 5 and "key-chain".startswith(rest[0]):
                    break                                   # `auth [md5] key-chain NAME`: a name
                if route_map and "community".startswith(t):
                    continue                                # `set community 100:1`, `match community L`
                cut = i + 1
                break
    if cut is None or cut >= len(tokens):
        if cut is None:                                     # last resort: the config-text fallback
            return lead + _apply(body, True)
        return lead + body
    return lead + " ".join(tokens[:cut] + [REDACTED])
