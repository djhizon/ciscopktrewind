"""Settings of PCs, laptops, servers and their services, as flat facts (0.3).

A fact is (key, value). SCHEMA below is the contract: every key ciscopktrewind reads,
what it's called in plain words, whether it's a secret, whether it changes on its own
(volatile: never a "change"), the order setters must run in, and whether undo can put
it back. Every getter/setter used here was measured on PT 9.0.0 (spike S9: 34/34 round
trip exactly; HANDOFF.md "0.3 spikes S8/S9"; docs/pt-api-methods.json).

Pure module: no Packet Tracer calls, no I/O. The PT JS that reads and writes these keys
lives in transports/pt_js.py and must produce/consume exactly these keys and values.

Key grammar (<...> are names as PT reports them; '.' inside a name is escaped as '%2E',
'%' as '%25', so keys split unambiguously):
  host.gateway                        default gateway (HostIpProcess)
  host.dns                            DNS server (DnsClientProcess.getServerIp)
  host.power                          device power (bool)
  port.<port>.ip / .mask              IPv4 address and mask
  port.<port>.dhcp                    DHCP client on (bool)
  port.<port>.ipv6                    IPv6 enabled (bool)
  port.<port>.ipv6_auto               IPv6 auto-config (bool)
  port.<port>.ipv6_addrs              canonical JSON list [{"address","prefix","type"}] sorted
  port.<port>.fw4 / .fw6              inbound firewall on (bool)
  port.<port>.mtu                     IP MTU (int)
  port.<port>.bw_auto / .duplex_auto  auto-negotiate (bool)
  port.<port>.mac                     MAC address
  port.<port>.power                   port power (bool)
  svc.dhcp.<port>.enabled             DHCP service on that port (bool)
  svc.dhcp.<port>.pool.<pool>.<f>     f in network, mask, router, dns, start, max, tftp, wlc
  svc.dns.enabled                     (bool)
  svc.dns.a.<name>                    A record -> IP
  svc.dns.cname.<name>                CNAME record -> host name
  svc.http.enabled / svc.https.enabled
  svc.http.page.<file>                page contents (text; images as PT gives them)
  svc.ftp.enabled
  svc.ftp.user.<user>.password        SECRET
  svc.ftp.user.<user>.perm            e.g. "RWDNL"
  svc.email.smtp / svc.email.pop3     (bool)
  svc.email.domain
  svc.email.account.<user>            SECRET (password). Add only: PT has no remove.
  svc.ntp.enabled / .auth (bool), svc.ntp.key (int), svc.ntp.md5 SECRET
  svc.syslog.enabled, svc.tftp.enabled (bool), svc.radius.port (int)
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from typing import Literal

from .model import Facts, FactValue
from .ops import Guard, Op

Undo = Literal["yes", "add-only", "edit-only", "no"]   # add-only: a removed entry can be re-added, an added one can't be removed
# edit-only: an entry's value can be put back, but the entry can't be created or deleted (S14: web pages)


@dataclass(frozen=True)
class FactSpec:
    pattern: str            # regex over the whole key; groups are names shown in the label
    label: str              # plain words; {0}, {1}... are the pattern's groups. Never shows a secret value.
    phase: int              # setter order within one Op: lower first
    secret: bool = False    # value never shown, logged, put in JSON/MCP output or the timeline
    volatile: bool = False  # changes by itself (e.g. DHCP-assigned): excluded from diffs and ids
    undo: Undo = "yes"
    group: str = "host"     # read tier: "host" every poll, "svc" every fifth poll (slow tier)


SCHEMA: tuple[FactSpec, ...] = (
    FactSpec(r"host\.power", "power", 0),
    FactSpec(r"port\.([^.]+)\.power", "{0} port power", 1),
    FactSpec(r"port\.([^.]+)\.dhcp", "{0} DHCP", 2),
    FactSpec(r"port\.([^.]+)\.ip", "{0} IP address", 3),
    FactSpec(r"port\.([^.]+)\.mask", "{0} subnet mask", 3),
    FactSpec(r"host\.gateway", "default gateway", 4),
    FactSpec(r"host\.dns", "DNS server", 5),
    FactSpec(r"port\.([^.]+)\.ipv6", "{0} IPv6", 6),
    FactSpec(r"port\.([^.]+)\.ipv6_auto", "{0} IPv6 auto-config", 7),
    FactSpec(r"port\.([^.]+)\.ipv6_addrs", "{0} IPv6 addresses", 8),
    FactSpec(r"port\.([^.]+)\.fw4", "{0} firewall", 9),
    FactSpec(r"port\.([^.]+)\.fw6", "{0} IPv6 firewall", 9),
    FactSpec(r"port\.([^.]+)\.mtu", "{0} MTU", 9),
    FactSpec(r"port\.([^.]+)\.bw_auto", "{0} speed auto-negotiation", 9),
    FactSpec(r"port\.([^.]+)\.duplex_auto", "{0} duplex auto-negotiation", 9),
    FactSpec(r"port\.([^.]+)\.mac", "{0} MAC address", 9),
    FactSpec(r"svc\.dhcp\.([^.]+)\.enabled", "DHCP service on {0}", 20, group="svc"),
    # One phase for every pool field, so a pool is removed or set as a unit (a split phase broke
    # pool renames: review C/D finding 1). Within a pool, to_ops orders fields so start comes
    # before max (setMaxUsers recomputes the end from the start, API notes).
    FactSpec(r"svc\.dhcp\.([^.]+)\.pool\.([^.]+)\.(network|mask|router|dns|start|max|tftp|wlc)",
             "DHCP pool {1} {2}", 21, group="svc"),
    FactSpec(r"svc\.dns\.enabled", "DNS service", 30, group="svc"),
    FactSpec(r"svc\.dns\.a\.([^.]+)", "DNS record {0}", 31, group="svc"),
    FactSpec(r"svc\.dns\.cname\.([^.]+)", "DNS alias {0}", 31, group="svc"),
    FactSpec(r"svc\.http\.enabled", "HTTP service", 40, group="svc"),
    FactSpec(r"svc\.https\.enabled", "HTTPS service", 40, group="svc"),
    FactSpec(r"svc\.http\.page\.([^.]+)", "web page {0}", 41, undo="edit-only", group="svc"),
    FactSpec(r"svc\.ftp\.enabled", "FTP service", 50, group="svc"),
    FactSpec(r"svc\.ftp\.user\.([^.]+)\.password", "FTP user {0} password", 51, secret=True, group="svc"),
    FactSpec(r"svc\.ftp\.user\.([^.]+)\.perm", "FTP user {0} permissions", 51, group="svc"),
    FactSpec(r"svc\.email\.smtp", "SMTP service", 60, group="svc"),
    FactSpec(r"svc\.email\.pop3", "POP3 service", 60, group="svc"),
    FactSpec(r"svc\.email\.domain", "email domain", 60, group="svc"),
    FactSpec(r"svc\.email\.account\.([^.]+)", "email account {0}", 61, secret=True, undo="add-only", group="svc"),
    FactSpec(r"svc\.ntp\.enabled", "NTP service", 70, group="svc"),
    FactSpec(r"svc\.ntp\.auth", "NTP authentication", 71, group="svc"),
    FactSpec(r"svc\.ntp\.key", "NTP key number", 71, group="svc"),
    FactSpec(r"svc\.ntp\.md5", "NTP key", 71, secret=True, group="svc"),
    FactSpec(r"svc\.syslog\.enabled", "Syslog service", 80, group="svc"),
    FactSpec(r"svc\.tftp\.enabled", "TFTP service", 80, group="svc"),
    FactSpec(r"svc\.radius\.port", "RADIUS port", 80, group="svc"),
)

_COMPILED = tuple((re.compile(s.pattern + r"\Z"), s) for s in SCHEMA)


def spec_for(key: str) -> FactSpec | None:
    """The schema entry for a key, or None if unknown (unknown keys are never applied)."""
    for rx, spec in _COMPILED:
        if rx.match(key):
            return spec
    return None


def escape_name(name: str) -> str:
    """A PT name as one key segment."""
    return name.replace("%", "%25").replace(".", "%2E")


def unescape_name(segment: str) -> str:
    return segment.replace("%2E", ".").replace("%25", "%")


# --- Package C (pure facts engine) fills these in. Signatures are frozen. -------------

REDACTED = "<redacted>"
_ABSENT = object()                       # a key missing from a Facts tuple
_LINE_MAX = 100                          # describe(): one line, at most this many characters
_VALUE_MAX = 32                          # describe(): longest value shown before it is cut


@dataclass(frozen=True)
class FactChange:
    key: str
    before: FactValue | None             # None: the key didn't exist (entry added)
    after: FactValue | None              # None: the key no longer exists (entry removed)

    def __repr__(self) -> str:           # never a secret value (invariant 9)
        if _is_secret(self.key):
            b = None if self.before is None else REDACTED
            a = None if self.after is None else REDACTED
        else:
            b, a = self.before, self.after
        return f"FactChange(key={self.key!r}, before={b!r}, after={a!r})"


def canonical_ipv6_addrs(addrs: list[dict] | str) -> str:
    """The canonical text of a port's IPv6 address list (key port.<port>.ipv6_addrs).

    Accepts the list PT gives (or its JSON text). Keeps address/prefix/type, upper-cases the
    address as PT returns it, sorts, and dumps compactly with sorted keys."""
    items = json.loads(addrs) if isinstance(addrs, str) else addrs
    out = []
    for item in items:
        d = {}
        if "address" in item:
            d["address"] = str(item["address"]).upper()
        for f in ("prefix", "type"):
            if f in item:
                d[f] = item[f]
        out.append(d)
    out.sort(key=lambda d: (d.get("address", ""), str(d.get("prefix", "")), str(d.get("type", ""))))
    return json.dumps(out, sort_keys=True, separators=(",", ":"))


def _is_secret(key: str) -> bool:
    spec = spec_for(key)
    return spec is None or spec.secret     # unknown keys are treated as secret: fail closed


def _norm(key: str, value):
    """The value as compared: ipv6_addrs canonicalised, everything else as is."""
    if isinstance(value, str) and key.endswith(".ipv6_addrs"):
        try:
            return canonical_ipv6_addrs(value)
        except (ValueError, TypeError, AttributeError):
            return value
    return value


def _same(key: str, a, b) -> bool:
    """Exact equality: types matter (True != 1 != "true")."""
    a, b = _norm(key, a), _norm(key, b)
    return type(a) is type(b) and a == b


def _port_of(key: str) -> str | None:
    parts = key.split(".")
    return parts[1] if len(parts) == 3 and parts[0] == "port" else None


def volatile_keys(facts: Facts) -> frozenset[str]:
    """Keys that change on their own right now: ip/mask/gateway/dns of a port or host whose
    DHCP is on, and anything a spec marks volatile. Excluded from diffs and snapshot ids."""
    out: set[str] = set()
    for key, value in facts:
        port = _port_of(key)
        if port is not None and key.endswith(".dhcp") and value is True:
            out.update((f"port.{port}.ip", f"port.{port}.mask", "host.gateway", "host.dns"))
        elif port is not None and key.endswith(".ipv6_auto") and value is True:
            out.add(f"port.{port}.ipv6_addrs")          # autoconfigured: not the student's doing
        else:
            spec = spec_for(key)
            if spec is not None and spec.volatile:
                out.add(key)
    return frozenset(out)


_LEASABLE = re.compile(r"(?:port\.[^.]+\.(?:ip|mask|ipv6_addrs)|host\.(?:gateway|dns))\Z")


def _to_dhcp(c: FactChange) -> bool:
    """A marker diff() emits when DHCP (or IPv6 auto-config) takes over a static value: before = the static value,
    after = None ("now assigned by DHCP"). Never applied, verified or listed; its inverse
    puts the static value back."""
    return c.after is None and _LEASABLE.match(c.key) is not None


def _order(key: str) -> tuple[int, str]:
    spec = spec_for(key)
    return (spec.phase if spec else 1 << 30, key)


_POOL_KEY = re.compile(r"(svc\.dhcp\.[^.]+\.pool\.[^.]+\.)([^.]+)\Z")
# Within one pool: start before max (setMaxUsers recomputes the end from the start).
_POOL_FIELDS = ("network", "mask", "router", "dns", "start", "tftp", "wlc", "max")
_V6_BEFORE_OFF = re.compile(r"port\.([^.]+)\.(?:ipv6_addrs|ipv6_auto)\Z")


def _apply_order(changes) -> list[FactChange]:
    """Changes in the order they must be applied: phase order, removals before sets within a
    phase, a pool's fields in _POOL_FIELDS order, and a port's IPv6 addresses/auto-config
    BEFORE its IPv6 is turned off (after it when turned on: plain phase order)."""
    off = {_port_of(c.key) for c in changes if c.key.endswith(".ipv6") and c.after is False}

    def rank(c: FactChange):
        phase = _order(c.key)[0]
        m = _V6_BEFORE_OFF.match(c.key)
        if m and m.group(1) in off:
            phase = _order(f"port.{m.group(1)}.ipv6")[0] - 0.5
        p = _POOL_KEY.match(c.key)
        if p and p.group(2) in _POOL_FIELDS:
            return (phase, c.after is not None, p.group(1), _POOL_FIELDS.index(p.group(2)))
        return (phase, c.after is not None, c.key, 0)
    return sorted(changes, key=rank)


def diff(before: Facts, after: Facts, unread: tuple[str, ...] = ()) -> tuple[FactChange, ...]:
    """Changed keys, sorted by (phase, key). Keys under any `unread` prefix, unknown keys and
    volatile keys are skipped.

    Volatile means volatile AFTER the change: DHCP turned on hides the leased address (not the
    student's doing); DHCP turned off with a typed static IP reports both. When DHCP takes
    over a value that was static before (port DHCP False -> True: its ip/mask, and the host's
    gateway/dns unless another port already had DHCP on), that key is reported as
    FactChange(key, <old static value>, None) so undo can put the static value back. Such a
    change is never applied by to_ops, checked by verify or listed by describe."""
    b, a = dict(before), dict(after)
    vol_before, vol_after = volatile_keys(before), volatile_keys(after)
    out = []
    for key in set(b) | set(a):
        if spec_for(key) is None or any(key.startswith(p) for p in unread):
            continue
        x, y = b.get(key, _ABSENT), a.get(key, _ABSENT)
        if key in vol_after:
            if key not in vol_before and x is not _ABSENT and _LEASABLE.match(key):
                out.append(FactChange(key, _norm(key, x), None))      # static value DHCP replaced
            continue
        if x is not _ABSENT and y is not _ABSENT and _same(key, x, y):
            continue
        out.append(FactChange(key, None if x is _ABSENT else _norm(key, x),
                              None if y is _ABSENT else _norm(key, y)))
    return tuple(sorted(out, key=lambda c: _order(c.key)))


def _label(key: str) -> str:
    spec = spec_for(key)
    if spec is None:
        return "a setting"
    m = re.match(spec.pattern + r"\Z", key)
    return spec.label.format(*(unescape_name(g) for g in m.groups()))


def _show(value: FactValue) -> str:
    if value is True:
        return "on"
    if value is False:
        return "off"
    text = " ".join(str(value).split()) or '""'
    return text if len(text) <= _VALUE_MAX else text[: _VALUE_MAX - 3] + "..."


def _describe_one(c: FactChange) -> tuple[str, str]:
    """(full line, short line) for one change; neither ever holds a secret value."""
    label = _label(c.key)
    if c.before is None:
        return f"{label} added", f"{label} added"
    if c.after is None:
        return f"{label} removed", f"{label} removed"
    short = f"{label} changed"
    if _is_secret(c.key) or c.key.startswith("svc.http.page.") or c.key.endswith(".ipv6_addrs"):
        return short, short
    return f"{label} {_show(c.before)} -> {_show(c.after)}", short


def describe(changes: tuple[FactChange, ...]) -> str:
    """One line for the timeline/watch output, e.g. "FastEthernet0 IP address 192.168.1.50 ->
    10.9.9.9 (+2 more)". Secret values are never included ("FTP user bob password changed")."""
    changes = tuple(c for c in changes if not _to_dhcp(c)) or changes
    if not changes:
        return "no settings changed"
    full, short = _describe_one(changes[0])
    more = f" (+{len(changes) - 1} more)" if len(changes) > 1 else ""
    for line in (full, short):
        if len(line) + len(more) <= _LINE_MAX:
            return line + more
    return short[: _LINE_MAX - len(more) - 3] + "..." + more


def inverse(changes: tuple[FactChange, ...]) -> tuple[tuple[FactChange, ...], tuple[str, ...]]:
    """(changes that undo these, keys that can't be undone precisely). A key with undo="no",
    or "add-only" when the change ADDED the entry, goes in the second tuple: the caller
    refuses and points to rewind.

    add-only (email accounts): only a removal can be undone (re-add); an added entry or a
    changed value (no setter) can't. edit-only (web pages): only a changed value can be
    undone; an added or removed entry can't."""
    undo: list[FactChange] = []
    cannot: list[str] = []
    for c in changes:
        spec = spec_for(c.key)
        if spec is None or spec.undo == "no" or (spec.undo == "add-only" and c.after is not None) or \
                (spec.undo == "edit-only" and (c.before is None or c.after is None)):
            cannot.append(c.key)
        else:
            undo.append(FactChange(c.key, c.after, c.before))
    # Undoing "DHCP turned off" turns it back on: the addresses it hands out are volatile
    # again, so the old leased ip/mask (and the host's gateway/dns) are not set statically;
    # they become "now assigned by DHCP" markers (never applied).
    leased = volatile_keys(tuple((c.key, c.after) for c in undo
                                 if c.key.endswith((".dhcp", ".ipv6_auto")) and c.after is not None))
    undo = [FactChange(c.key, c.before, None) if c.key in leased and _LEASABLE.match(c.key) else c
            for c in undo]
    undo = [c for c in undo if c.before is not None or c.after is not None]
    return tuple(_apply_order(undo)), tuple(cannot)


def to_ops(device_key: str, device_name: str, serial: str, changes: tuple[FactChange, ...],
           expect: Facts) -> tuple[Op, ...]:
    """Ops that apply `changes` in phase order, each guarded by serial + the expected current
    values of the keys it touches. Removals (after=None) become "remove_facts" Ops."""
    for c in changes:
        if spec_for(c.key) is None:
            raise ValueError(f"unknown setting {c.key!r}: never applied")
    state = dict(expect)                 # what PT holds before each Op, as the Ops are built
    todo = [c for c in changes if not _to_dhcp(c)]   # "now assigned by DHCP": turning DHCP on does it
    # PT removes a DHCP pool as a whole, so a pool that loses any key is removed entirely
    # and its remaining fields are set again (one remove Op, then one set Op for that pool).
    pools: dict[str, dict] = {}
    for c in todo:
        p = _POOL_KEY.match(c.key)
        if p and c.after is None:
            pools[p.group(1)] = {}
    if pools:
        for prefix in pools:
            target = {k: v for k, v in state.items() if k.startswith(prefix)}
            for c in todo:
                if c.key.startswith(prefix):
                    if c.after is None:
                        target.pop(c.key, None)
                    else:
                        target[c.key] = c.after
            pools[prefix] = target
        todo = [c for c in todo if not any(c.key.startswith(p) for p in pools)]
        for prefix, target in pools.items():
            todo += [FactChange(k, state.get(k), None) for k in state if k.startswith(prefix)]
            todo += [FactChange(k, None, v) for k, v in target.items()]
    runs: list[tuple[str, list[FactChange]]] = []
    for c in _apply_order(todo):
        kind = "remove_facts" if c.after is None else "set_facts"
        if runs and runs[-1][0] == kind:
            runs[-1][1].append(c)
        else:
            runs.append((kind, [c]))
    ops = []
    for kind, run in runs:
        # Guard.expect is hidden from repr, so secret values may go in. A key missing from
        # the state is guarded as None: "must not exist" (an entry about to be re-added).
        guard = Guard(serial=serial, expect=tuple((c.key, state.get(c.key)) for c in run))
        if kind == "remove_facts":
            args = {"keys": [c.key for c in run]}
            for c in run:
                p = _POOL_KEY.match(c.key)
                for k in [k for k in state if k == c.key or (p and k.startswith(p.group(1)))]:
                    del state[k]
        else:
            args = {"facts": [[c.key, c.after] for c in run]}
            state.update((c.key, c.after) for c in run)
        ops.append(Op(op_id=uuid.uuid4().hex, kind=kind, device_key=device_key,
                      device_name=device_name, args=args, guard=guard))
    return tuple(ops)


def verify(wanted: tuple[FactChange, ...], readback: Facts) -> tuple[str, ...]:
    """Keys whose read-back value differs from what was wanted (empty = checked)."""
    got = dict(readback)
    bad = []
    for c in wanted:
        if _to_dhcp(c):
            continue                     # assigned by DHCP: volatile, nothing to check
        have = got.get(c.key, _ABSENT)
        if c.after is None:
            ok = have is _ABSENT
        else:
            ok = have is not _ABSENT and _same(c.key, have, c.after)
        if not ok:
            bad.append(c.key)
    return tuple(bad)


def redact(facts: Facts) -> Facts:
    """The same facts with every secret value replaced by "<redacted>" (for display/JSON)."""
    return tuple((k, REDACTED if _is_secret(k) else v) for k, v in facts)
