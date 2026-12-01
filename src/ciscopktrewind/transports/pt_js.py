"""The Script-Engine JS that reads and changes a Packet Tracer lab (0.3, package E).

Pure: builds JS text and turns ops.Op args into the structured actions that JS runs. No
I/O. transports/pt.py sends it. Rules every block here keeps (plan-v03.md invariants):

  - Every value enters the JS through `_js()` (JSON), never by string formatting.
  - ES5 only (PT's script engine): `var`, `function`, no arrows, no `let`, no Math.imul.
  - Every PT call sits inside a try/catch: per device and per section on reads (one bad
    device never blinds the read, defect 23), and around each op body. An uncaught error
    opens a modal in PT and freezes the bridge.
  - Reads build fact KEYS here in JS (facts.py grammar, names escaped with escape_name);
    writes receive ACTIONS that Python already parsed out of the keys.

Getters and setters are the ones measured on PT 9.0.0 (HANDOFF.md S8/S9/S10/S12/S14,
spikes/spike_s9_roundtrip.py, docs/pt-api-methods.json). Anything not measured is listed
in the work-package report for the lead to prove on real PT.

Op JS contract (for transports/guard.guarded): `op_js(op)` is ONE statement that calls
`reportResult(R)` exactly once with an OBJECT (not JSON text):
  {op_id, outcome, detail, readback: [[key, value], ...]}
guarded() stores that object in its ledger and reports it as JSON.
"""

from __future__ import annotations

import json
import re

from ..facts import escape_name, spec_for, unescape_name

# Cables: S14 measured that a console cable is created with 8108 but READS as "8102",
# and createLink(..., 8102) fails. topology.py maps read -> create; here we accept
# either and know what a created enum reads back as.
CREATE_FOR_READ = {"8102": 8108}
READ_FOR_CREATE = {8108: "8102"}

CANVAS_KINDS = frozenset({"note_add", "note_remove", "note_change", "description_set"})


class Unsupported(Exception):
    """The op asks for something PT can't do (or we never measured): nothing is sent."""


def _js(value) -> str:
    """Every value that enters generated JS goes through here (never an f-string).

    JSON with every non-ASCII character escaped; '<', '>' and '&' are escaped too so a
    value like '</script>' can't end an HTML script element on any path the bridge takes.
    """
    text = json.dumps(value, ensure_ascii=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


# ---------------------------------------------------------------------------------------
# The "config" guard (lead decision): FNV-1a 32 over the UTF-8 bytes of the RAW running-
# config, exactly as enterCommand('show running-config','enable').second returns it; 8
# lowercase hex characters. Python's definition is verify.fnv1a32 (package G); JS __fnv
# matches it byte for byte (tested under node, non-ASCII included).
# ---------------------------------------------------------------------------------------

def _fnv1a32_local(text: str) -> str:
    h = 0x811C9DC5
    for b in text.encode("utf-8"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return f"{h:08x}"


def config_fnv(text: str) -> str:
    """The guard value for "config" (verify.fnv1a32 of the raw running-config text)."""
    try:
        from ..verify import fnv1a32
    except ImportError:                  # package G not merged yet: the same definition
        fnv1a32 = _fnv1a32_local
    return fnv1a32(text)


def _vlan_text_local(vlans) -> str:
    rows = sorted((int(v.number), str(v.name)) for v in vlans)
    return "".join(f"{n} {name}\n" for n, name in rows)


def vlans_fnv(vlans) -> str:
    """The guard value for "vlans": fnv1a32(verify.vlan_text(table)) (package G's definition;
    a local copy of the documented form is used until it lands)."""
    try:
        from ..verify import vlan_text
    except ImportError:
        vlan_text = _vlan_text_local
    return config_fnv(vlan_text(vlans))


def canonical_ipv6_addrs(addrs) -> str:
    """facts.canonical_ipv6_addrs (package C) when it exists; else the same definition here."""
    try:
        from ..facts import canonical_ipv6_addrs as theirs
    except ImportError:
        theirs = None
    if theirs is not None:
        return theirs(addrs)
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


LIB = r"""
function __has(o, m) { return o !== null && o !== undefined && typeof o[m] === 'function'; }
function __B(x) { return x === true || x === 'true' || x === 1; }
function __S(x) { return (x === null || x === undefined) ? '' : String(x); }
function __N(x) { var n = Number(x); return isNaN(n) ? 0 : n; }
function __esc(s) { return String(s).replace(/%/g, '%25').replace(/\./g, '%2E'); }
function __proc(d, n) { try { var p = d.getProcess(n); return p ? p : null; } catch (e) { return null; } }
function __isArr(x) { return Object.prototype.toString.call(x) === '[object Array]'; }
function __list(x) {
  if (x === null || x === undefined) { return []; }
  if (__isArr(x)) { return x; }
  var r = []; if (typeof x.length === 'number' && typeof x !== 'string') {
    for (var i = 0; i < x.length; i++) { r.push(x[i]); } }
  return r;
}
function __sec(R, prefix, fn) {
  if (!__need(R, prefix)) { return; }
  try { fn(); } catch (e) { R.u.push(prefix); R.e.push(prefix + ': ' + String(e).slice(0, 120)); }
}
// Unread entries are either a full key or a prefix ending in '.': a prefix covers only keys
// that start with it, a full key only itself (never a longer name that starts the same).
function __covers(u, k) { return u === k || (u.charAt(u.length - 1) === '.' && k.indexOf(u) === 0); }
// R.w: null = read everything; else the keys an op touches (targeted read). A section is
// read when one of those keys is the section itself or lies under it.
function __need(R, sec) {
  if (!R.w) { return true; }
  for (var i = 0; i < R.w.length; i++) { if (__covers(sec, R.w[i]) || (sec.charAt(sec.length - 1) !== '.' && R.w[i] === sec)) { return true; } }
  return false;
}
var __PAGE_MAX = 65536, __PAGES_MAX = 262144;
function __httpOn(d) {   // true only when HttpServer.isEnabled() says so right now
  var h = __proc(d, 'HttpServer');
  try { return !!h && __has(h, 'isEnabled') && h.isEnabled() === true; } catch (e) { return false; }
}
function __canon6(list) {
  var items = [], i, k;
  list = __list(list);
  for (i = 0; i < list.length; i++) {
    var x = list[i], o = {};
    if (x && x.address !== undefined) { o.address = String(x.address).toUpperCase(); }
    if (x && x.prefix !== undefined) { o.prefix = x.prefix; }
    if (x && x.type !== undefined) { o.type = x.type; }
    items.push(o);
  }
  function key(o) { return [o.address === undefined ? '' : o.address,
                            o.prefix === undefined ? '' : String(o.prefix),
                            o.type === undefined ? '' : String(o.type)]; }
  items.sort(function (a, b) { var p = key(a), q = key(b);
    for (var j = 0; j < 3; j++) { if (p[j] < q[j]) { return -1; } if (p[j] > q[j]) { return 1; } } return 0; });
  var out = [];
  for (i = 0; i < items.length; i++) {
    var parts = [], names = ['address', 'prefix', 'type'];
    for (k = 0; k < 3; k++) { if (items[i][names[k]] !== undefined) {
      parts.push(JSON.stringify(names[k]) + ':' + JSON.stringify(items[i][names[k]])); } }
    out.push('{' + parts.join(',') + '}');
  }
  return '[' + out.join(',') + ']';
}
function __eqFact(k, a, b) {
  if (a === null || a === undefined || b === null || b === undefined) { return (a === null || a === undefined) && (b === null || b === undefined); }
  if (/\.ipv6_addrs$/.test(k) && typeof a === 'string' && typeof b === 'string') {
    try { return __canon6(JSON.parse(a)) === __canon6(JSON.parse(b)); } catch (e) { return a === b; }
  }
  return a === b;
}

// ---- FNV-1a 32 over UTF-8 (verify.fnv1a32) ----
function __fnv(text) {
  if (text === null) { return null; }
  var h = 0x811c9dc5, i = 0, n = text.length;
  function eat(b) { h = (h ^ b) >>> 0; h = (h + (h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24)) >>> 0; }
  while (i < n) {
    var c = text.charCodeAt(i++);
    if (c >= 0xd800 && c <= 0xdbff && i < n) {
      var c2 = text.charCodeAt(i);
      if (c2 >= 0xdc00 && c2 <= 0xdfff) { i++; c = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00); }
    }
    if (c < 0x80) { eat(c); }
    else if (c < 0x800) { eat(0xc0 | (c >> 6)); eat(0x80 | (c & 63)); }
    else if (c < 0x10000) { eat(0xe0 | (c >> 12)); eat(0x80 | ((c >> 6) & 63)); eat(0x80 | (c & 63)); }
    else { eat(0xf0 | (c >> 18)); eat(0x80 | ((c >> 12) & 63)); eat(0x80 | ((c >> 6) & 63)); eat(0x80 | (c & 63)); }
  }
  return ('0000000' + h.toString(16)).slice(-8);
}
function __vlanHash(d) {   // fnv1a32 of verify.vlan_text: "<number> <name>\n" sorted by number; null: no VLAN table
  var vm = __proc(d, 'VlanManager'); if (!vm) { return null; }
  var rows = [];
  for (var i = 0; i < vm.getVlanCount(); i++) { var x = vm.getVlanAt(i); rows.push([Number(x.getVlanNumber()), String(x.getName())]); }
  rows.sort(function (a, b) { return a[0] - b[0] || (a[1] < b[1] ? -1 : (a[1] > b[1] ? 1 : 0)); });
  var t = ''; for (var j = 0; j < rows.length; j++) { t += rows[j][0] + ' ' + rows[j][1] + '\n'; }
  return __fnv(t);
}
function __cfgHash(d) {
  if (!__has(d, 'enterCommand')) { return null; }
  return __fnv(String(d.enterCommand('show running-config', 'enable').second));
}

// ---- hosts: facts (facts.py key grammar) ----
function __port(d, name, R) {
  var P = 'port.' + __esc(name) + '.';
  __sec(R, P, function () {
    var p = d.getPort(name); if (!p) { return; }
    function g(m, k, conv) { if (__has(p, m)) { R.f[P + k] = conv(p[m]()); } }
    // ip and mask are ALWAYS reported (facts.py reads a missing one as "DHCP took over")
    R.f[P + 'ip'] = __has(p, 'getIpAddress') ? __S(p.getIpAddress()) : '';
    R.f[P + 'mask'] = __has(p, 'getSubnetMask') ? __S(p.getSubnetMask()) : '';
    g('isDhcpClientOn', 'dhcp', __B);
    g('isIpv6Enabled', 'ipv6', __B); g('isIpv6AddressAutoConfig', 'ipv6_auto', __B);
    // the IPv6 address list is ALWAYS reported too ("[]" when empty or not readable on this port)
    R.f[P + 'ipv6_addrs'] = __has(p, 'getIpv6Addresses') ? __canon6(JSON.parse(JSON.stringify(__list(p.getIpv6Addresses())))) : '[]';
    g('isInboundFirewallOn', 'fw4', __B); g('isInboundIpv6FirewallOn', 'fw6', __B); g('getIpMtu', 'mtu', __N);
    g('isBandwidthAutoNegotiate', 'bw_auto', __B); g('isDuplexAutoNegotiate', 'duplex_auto', __B);
    g('getMacAddress', 'mac', __S); g('isPowerOn', 'power', __B);
  });
}
function __dhcpPort(dm, name, R) {
  var P = 'svc.dhcp.' + __esc(name) + '.';
  __sec(R, P, function () {
    var s = dm.getDhcpServerProcessByPortName(name); if (!s) { return; }
    R.f[P + 'enabled'] = __B(s.isEnable());
    for (var i = 0; i < s.getPoolCount(); i++) {
      var pl = s.getPoolAt(i), Q = P + 'pool.' + __esc(__S(pl.getDhcpPoolName())) + '.';
      R.f[Q + 'network'] = __S(pl.getNetworkAddress()); R.f[Q + 'mask'] = __S(pl.getSubnetMask());
      R.f[Q + 'router'] = __S(pl.getDefaultRouter()); R.f[Q + 'dns'] = __S(pl.getDnsServerIp());
      R.f[Q + 'start'] = __S(pl.getStartIp()); R.f[Q + 'max'] = __N(pl.getMaxUsers());
    }
  });
}
function __dnsRr(x) {   // {name, ipAddress | hostName, pduType} as JSON (S9)
  x = JSON.parse(JSON.stringify(x));
  var t = x.pduType, host = x.hostName || x.canonicalName || x.cname || '';
  if (t === 'DnsRrA') { return ['svc.dns.a.' + __esc(__S(x.name)), __S(x.ipAddress), __S(x.name)]; }
  if (t === 'DnsRrCname') { return ['svc.dns.cname.' + __esc(__S(x.name)), __S(host), __S(x.name)]; }
  return null;
}
function __emailAccounts(raw) {   // {ok, acc: [[user, password]]}; ok=false: can't split exactly
  var items, i, acc = [], seen = {};
  if (typeof raw === 'string' || raw instanceof String) {
    raw = String(raw); items = raw === '' ? [] : raw.split(',');
    if (items.length && items[items.length - 1] === '') { items.pop(); }
  } else if (raw === null || raw === undefined) { items = []; }
  else { items = __list(raw); if (!items.length && String(raw) !== '') { items = String(raw).split(','); } }
  for (i = 0; i < items.length; i++) {
    var s = String(items[i]), c = s.indexOf(':');
    if (c <= 0 || s.indexOf(':', c + 1) >= 0 || s.indexOf(',') >= 0) { return {ok: false, acc: []}; }
    var u = s.slice(0, c);
    if (seen[u]) { return {ok: false, acc: []}; }
    seen[u] = true; acc.push([u, s.slice(c + 1)]);
  }
  return {ok: true, acc: acc};
}
function __services(d, names, R) {
  var i, dm = __proc(d, 'DhcpServerMain');
  if (dm && __has(dm, 'getDhcpServerProcessByPortName')) { for (i = 0; i < names.length; i++) { __dhcpPort(dm, names[i], R); } }
  var dn = __proc(d, 'DnsServerProcess');
  if (dn && __has(dn, 'getSizeOfNameServerDb')) { __sec(R, 'svc.dns.', function () {
    R.f['svc.dns.enabled'] = __B(dn.isEnabled());
    var dup = {}, got = {};
    for (var j = 0; j < dn.getSizeOfNameServerDb(); j++) {
      var r = __dnsRr(dn.getRrFromNameServerDbAt(j)); if (!r) { continue; }
      if (got[r[0]]) { dup[r[0]] = true; } else { got[r[0]] = true; R.f[r[0]] = r[1]; }
    }
    for (var k in dup) { if (dup.hasOwnProperty(k)) { delete R.f[k]; R.u.push(k); } }   // full keys: only those
  }); }
  var h = __proc(d, 'HttpServer');
  if (h && __has(h, 'isEnabled')) {
    __sec(R, 'svc.http.enabled', function () { R.f['svc.http.enabled'] = __B(h.isEnabled()); });
    __sec(R, 'svc.http.page.', function () {
      // PT CRASHES (SIGSEGV in CHttpServer::getPage) when getPage runs with HTTP off:
      // pages are read only while HTTP is on, checked right before every getPage.
      if (!__httpOn(d)) { R.u.push('svc.http.page.'); return; }
      var fm = __proc(d, 'FileManager'); if (!fm) { return; }
      var fs = fm.getFileSystem('http:'); if (!fs) { return; }
      var total = 0;   // caps keep the reply lean; a page over a cap is unread, never cut short
      for (var j = 0; j < fs.getFileCount(); j++) { var nm = __S(fs.getFileAt(j).getName()), pk = 'svc.http.page.' + __esc(nm);
        if (R.w && R.w.indexOf(pk) < 0) { continue; }
        if (!__httpOn(d)) { R.u.push('svc.http.page.'); return; }
        var body = __S(h.getPage(nm));
        if (body.length > __PAGE_MAX || total + body.length > __PAGES_MAX) { R.u.push(pk); continue; }
        total += body.length; R.f[pk] = body; }
    });
  }
  var hs = __proc(d, 'HttpsServer');
  if (hs && __has(hs, 'isHttpsEnabled')) { __sec(R, 'svc.https.', function () { R.f['svc.https.enabled'] = __B(hs.isHttpsEnabled()); }); }
  var ftp = __proc(d, 'FtpServer');
  if (ftp && __has(ftp, 'getFtpUserAccountManager')) { __sec(R, 'svc.ftp.', function () {
    R.f['svc.ftp.enabled'] = __B(ftp.isEnabled());
    var m = ftp.getFtpUserAccountManager();
    for (var j = 0; j < m.getUsersCount(); j++) { var U = 'svc.ftp.user.' + __esc(__S(m.getUsernameAt(j))) + '.';
      R.f[U + 'password'] = __S(m.getPasswordAt(j)); R.f[U + 'perm'] = __S(m.getPermissionAt(j)); }
  }); }
  var smtp = __proc(d, 'SmtpServer'), pop = __proc(d, 'Pop3Server'), em = __proc(d, 'EmailServer');
  if (smtp && __has(smtp, 'isEnabled')) {
    __sec(R, 'svc.email.smtp', function () { R.f['svc.email.smtp'] = __B(smtp.isEnabled()); });
    __sec(R, 'svc.email.domain', function () { R.f['svc.email.domain'] = __S(smtp.getServerDomainName()); });
  }
  if (pop && __has(pop, 'isEnabled')) { __sec(R, 'svc.email.pop3', function () { R.f['svc.email.pop3'] = __B(pop.isEnabled()); }); }
  if (em && __has(em, 'getAllEmailAcctAsStrings')) { __sec(R, 'svc.email.account.', function () {
    var a = __emailAccounts(em.getAllEmailAcctAsStrings());
    if (!a.ok) { R.u.push('svc.email.account.');
      R.e.push('svc.email.account.: an email password or user name holds ":" or ",", so accounts are not read'); return; }
    for (var j = 0; j < a.acc.length; j++) { R.f['svc.email.account.' + __esc(a.acc[j][0])] = a.acc[j][1]; }
  }); }
  var ntp = __proc(d, 'NtpServerProcess');
  if (ntp && __has(ntp, 'isEnabled')) { __sec(R, 'svc.ntp.', function () {
    R.f['svc.ntp.enabled'] = __B(ntp.isEnabled()); R.f['svc.ntp.auth'] = __B(ntp.getNtpServerAuthentication());
    R.f['svc.ntp.key'] = __N(ntp.getKeyId()); R.f['svc.ntp.md5'] = __S(ntp.getServerMd5Str());
  }); }
  var sl = __proc(d, 'SyslogServer');
  if (sl && __has(sl, 'isEnabled')) { __sec(R, 'svc.syslog.', function () { R.f['svc.syslog.enabled'] = __B(sl.isEnabled()); }); }
  var tf = __proc(d, 'TftpServer');
  if (tf && __has(tf, 'isEnabled')) { __sec(R, 'svc.tftp.', function () { R.f['svc.tftp.enabled'] = __B(tf.isEnabled()); }); }
  var rad = __proc(d, 'RadiusServerProcess');
  if (rad && __has(rad, 'getPort')) { __sec(R, 'svc.radius.', function () { R.f['svc.radius.port'] = __N(rad.getPort()); }); }
}
function __hostRead(d, full, want) {
  var R = {f: {}, u: [], e: [], w: want || null}, names = [];
  __sec(R, 'host.power', function () { if (__has(d, 'getPower')) { R.f['host.power'] = __B(d.getPower()); } });
  // gateway and DNS are ALWAYS reported ("" when the host has no such process)
  __sec(R, 'host.gateway', function () { var p = __proc(d, 'HostIpProcess');
    R.f['host.gateway'] = __has(p, 'getDefaultGateway') ? __S(p.getDefaultGateway()) : ''; });
  __sec(R, 'host.dns', function () { var p = __proc(d, 'DnsClientProcess');
    R.f['host.dns'] = __has(p, 'getServerIp') ? __S(p.getServerIp()) : ''; });
  if (__need(R, 'port.') || __need(R, 'svc.dhcp.')) {
    var R0 = R.w; R.w = null;
    __sec(R, 'port.', function () { var L = __list(d.getPorts()); for (var i = 0; i < L.length; i++) { names.push(String(L[i])); } });
    R.w = R0;
  }
  for (var i = 0; i < names.length; i++) { __port(d, names[i], R); }
  if (full) { __services(d, names, R); } else { R.u.push('svc.'); }
  delete R.w;
  return R;
}
function __unreadCovers(R, k) { for (var i = 0; i < R.u.length; i++) { if (__covers(R.u[i], k)) { return true; } } return false; }

// ---- cables ----
function __linkPeer(d, port) {   // null: no such port; '' free; else the peer device
  var p = d.getPort(port); if (!p) { return null; }
  var l = p.getLink(); if (!l) { return ''; }
  var p1 = l.getPort1(), p2 = l.getPort2();
  var mine = String(p1.getOwnerDevice().getName()) === String(d.getName()) && String(p1.getName()) === String(port);
  return (mine ? p2 : p1).getOwnerDevice();
}
function __linkVal(d, port) {   // null: no such port; '': free; else "<peer name>:<peer port>" (split on the LAST ':')
  var p = d.getPort(port); if (!p) { return null; }
  var l = p.getLink(); if (!l) { return ''; }
  var p1 = l.getPort1(), p2 = l.getPort2();
  var mine = String(p1.getOwnerDevice().getName()) === String(d.getName()) && String(p1.getName()) === String(port);
  var o = mine ? p2 : p1;
  return String(o.getOwnerDevice().getName()) + ':' + String(o.getName());
}
"""


# ---------------------------------------------------------------------------------------
# read_lab
# ---------------------------------------------------------------------------------------

# Measured (S10): one call reads the whole lab in ~16 ms (4 devices) to ~41 ms (19).
# Device types: 0 router, 1 switch, 16 multilayer switch run IOS; the hidden
# "Power Distribution Device" is skipped. Reply (short names keep it lean):
#   t: PT Date.now(); devices: IOS as 0.2; others: [name, model, serial] (every non-IOS);
#   hosts: [{n, f: {key: value}, u: [unread prefixes], e: [section errors]}];
#   topo: [name, model, serial, type, x, y, power]; links: [n1, p1, n2, p2, cable, m1, s1, m2, s2];
#   notes: [[id, text, x, y]] | null; desc: string | null; modes; errors; bad (=> incomplete)
_READ_LAB = r"""
var OPT = %(opt)s;
var FULL = %(full)s;
var net = ipc.network(), aw = null, out = {t: Date.now(), devices: [], others: [], hosts: [], topo: [], links: [],
  notes: [], desc: null, modes: {}, errors: [], bad: false};
try { aw = ipc.appWindow(); } catch (e) { aw = null; }
function v(o, m) { try { return (o && typeof o[m] === 'function') ? o[m]() : null; } catch (e) { return null; } }
function oneDevice(i) {
  var d = null, name = '#' + i;
  try {
    d = net.getDeviceAt(i); name = String(d.getName());
    if (name.indexOf('Power Distribution') === 0) { return; }
    var type = v(d, 'getType'), model = String(d.getModel()), serial = String(v(d, 'getSerialNumber') || '');
    var px = v(d, 'getXCoordinate'), py = v(d, 'getYCoordinate'), pw = v(d, 'getPower');
    if (px === null || py === null || pw === null) { out.errors.push(name + ': position or power could not be read'); }
    out.topo.push([name, model, serial, type === null ? -1 : Number(type), px === null ? 0 : Number(px),
                   py === null ? 0 : Number(py), pw === null ? true : __B(pw)]);
    var ident = {name: name, model: model, serial: serial, hostname: String(v(d, 'getHostName') || name)};
    if ((type === 0 || type === 1 || type === 16) && typeof d.enterCommand === 'function') {
      ident.booting = v(d, 'isBooting') === true;
      ident.up = v(d, 'getUpTime');
      if (OPT.console) { var cl = v(d, 'getCommandLine');
        if (cl) { ident.con = String(v(cl, 'getOutput') || ''); ident.prompt = String(v(cl, 'getPrompt') || ''); } }
      if (!ident.booting) {
        ident.run = String(d.enterCommand('show running-config', 'enable').second);
        if (OPT.startup === true || OPT.startup.indexOf(name) >= 0) {
          ident.startup = String(d.enterCommand('show startup-config', 'enable').second); }
        var vm = null; try { vm = d.getProcess('VlanManager'); } catch (e) { vm = null; }
        if (vm) { ident.vlans = []; for (var k = 0; k < vm.getVlanCount(); k++) {
          var x = vm.getVlanAt(k); ident.vlans.push([x.getVlanNumber(), String(x.getName())]); } }
      }
      out.devices.push(ident);
    } else {
      out.others.push([name, model, serial]);
      if (__list(v(d, 'getPorts')).length) {
        var R = __hostRead(d, FULL);
        out.hosts.push({n: name, m: model, s: serial, f: R.f, u: R.u, e: R.e});
      }
    }
  } catch (e) { out.bad = true; out.errors.push(name + ': could not be read (' + String(e).slice(0, 120) + ')'); }
}
var count = 0;
try { count = net.getDeviceCount(); } catch (e) { out.bad = true; out.errors.push('the device list could not be read'); }
for (var i = 0; i < count; i++) { oneDevice(i); }
function oneLink(k) {
  try {
    var l = net.getLinkAt(k), cls = '';
    try { cls = String(l.getClassName()); } catch (e) { cls = ''; }
    if (cls === 'Antenna') { return; }   // a wireless signal, not a cable
    var p1 = l.getPort1(), p2 = l.getPort2(), d1 = p1.getOwnerDevice(), d2 = p2.getOwnerDevice();
    out.links.push([String(d1.getName()), String(p1.getName()), String(d2.getName()), String(p2.getName()),
                    String(l.getConnectionType()), String(d1.getModel()), String(v(d1, 'getSerialNumber') || ''),
                    String(d2.getModel()), String(v(d2, 'getSerialNumber') || '')]);
  } catch (e) { out.bad = true; out.errors.push('cable ' + k + ': could not be read (' + String(e).slice(0, 120) + ')'); }
}
var lc = 0;
try { lc = net.getLinkCount(); } catch (e) { out.bad = true; out.errors.push('the cable list could not be read'); }
for (var j = 0; j < lc; j++) { oneLink(j); }
try {
  var lw = aw.getActiveWorkspace().getLogicalWorkspace();
  if (__has(lw, 'getCanvasNoteIds')) {
    var ids = __list(lw.getCanvasNoteIds());
    // getCanvasNoteIds also lists 2 hidden port labels PER CABLE (text "", at [3,9], ids that
    // change on every re-cable; real-PT proof): an empty note is never a student's, so skip it.
    for (var q = 0; q < ids.length; q++) { var id = String(ids[q]), nt = __S(lw.getCanvasNoteText(id));
      if (nt === '') { continue; }
      out.notes.push([id, nt, Number(lw.getCanvasItemX(id)), Number(lw.getCanvasItemY(id))]); }
  }
} catch (e) { out.notes = null; out.bad = true; out.errors.push('canvas notes could not be read'); }
try { var af = aw.getActiveFile(); out.desc = af ? __S(af.getNetworkDescription()) : null;
      out.modes.activity = af ? __B(v(af, 'isActivityFile')) : false; } catch (e) { out.desc = null; }
try { out.modes.simulation = __B(v(aw, 'isSimulationMode')); out.modes.realtime = __B(v(aw, 'isRealtimeMode')); } catch (e) {}
reportResult(JSON.stringify(out));
"""


def read_lab_js(console: bool, startup, full: bool) -> str:
    opt = _js({"console": bool(console), "startup": True if startup is True else list(startup or ())})
    return LIB + _READ_LAB % {"opt": opt, "full": _js(bool(full))}


MODES_JS = LIB + r"""
var aw = ipc.appWindow(), out = {};
try { var af = aw.getActiveFile(); out.activity = af && __has(af, 'isActivityFile') ? __B(af.isActivityFile()) : false; } catch (e) { out.activity = null; }
try { out.simulation = __has(aw, 'isSimulationMode') ? __B(aw.isSimulationMode()) : null; } catch (e) { out.simulation = null; }
try { out.realtime = __has(aw, 'isRealtimeMode') ? __B(aw.isRealtimeMode()) : null; } catch (e) { out.realtime = null; }
reportResult(JSON.stringify(out));
"""


# ---------------------------------------------------------------------------------------
# Ops: Python turns keys into actions; JS checks the guard, applies, reads back.
# ---------------------------------------------------------------------------------------

_BOOL_KEYS = re.compile(
    r"(host\.power|port\.[^.]+\.(power|dhcp|ipv6|ipv6_auto|fw4|fw6|bw_auto|duplex_auto)"
    r"|svc\.dhcp\.[^.]+\.enabled|svc\.(dns|http|https|ftp|ntp|syslog|tftp)\.enabled"
    r"|svc\.email\.(smtp|pop3)|svc\.ntp\.auth)\Z")
_INT_KEYS = re.compile(r"(port\.[^.]+\.mtu|svc\.dhcp\.[^.]+\.pool\.[^.]+\.max|svc\.ntp\.key|svc\.radius\.port)\Z")


def fact_type(key: str) -> type:
    """bool, int or str: the Python type a fact's value has."""
    if _BOOL_KEYS.match(key):
        return bool
    if _INT_KEYS.match(key):
        return int
    return str


def coerce_fact(key: str, value):
    """A value read from PT as the type the schema means (JSON numbers may come as floats)."""
    if key.endswith(".ipv6_addrs") and isinstance(value, str):
        try:
            return canonical_ipv6_addrs(value)
        except (ValueError, TypeError, AttributeError):
            return value
    t = fact_type(key)
    if t is bool:
        return value is True or value == "true"
    if t is int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0
    return "" if value is None else str(value)


def _check_value(key: str, value):
    t = fact_type(key)
    ok = isinstance(value, bool) if t is bool else (
        isinstance(value, int) and not isinstance(value, bool) if t is int else isinstance(value, str))
    if not ok:
        raise Unsupported(f"the value for {key} has the wrong type")
    return value


def _split(key: str) -> list[str]:
    if spec_for(key) is None:
        raise Unsupported(f"unknown setting {key}")
    return [unescape_name(s) for s in key.split(".")]


_PORT_SIMPLE = {"power", "dhcp", "ipv6", "ipv6_auto", "fw4", "fw6", "mtu", "bw_auto", "duplex_auto", "mac"}
_SIMPLE_SVC = {
    ("dns", "enabled"): "dns.enabled", ("http", "enabled"): "http.enabled", ("https", "enabled"): "https.enabled",
    ("ftp", "enabled"): "ftp.enabled", ("email", "smtp"): "email.smtp", ("email", "pop3"): "email.pop3",
    ("email", "domain"): "email.domain", ("ntp", "enabled"): "ntp.enabled", ("ntp", "auth"): "ntp.auth",
    ("ntp", "key"): "ntp.key", ("ntp", "md5"): "ntp.md5", ("syslog", "enabled"): "syslog.enabled",
    ("tftp", "enabled"): "tftp.enabled", ("radius", "port"): "radius.port",
}
_POOL_SETTABLE = ("network", "mask", "router", "dns", "start", "max")


def set_actions(facts) -> list[dict]:
    """[[key, value], ...] -> actions in the order the facts arrive (ip+mask, the fields of one
    DHCP pool and an FTP user's password+permission each merge into one action)."""
    pairs = []
    for item in facts:
        key, value = item[0], item[1]
        spec = spec_for(key)
        if spec is None:
            raise Unsupported(f"unknown setting {key}")
        pairs.append((spec.phase, key, value))
    # No re-sorting: facts.to_ops is the authority on order (e.g. IPv6 addresses and
    # auto-config BEFORE turning IPv6 off). Merged actions sit at their first key.
    out: list[dict] = []
    merged: dict[tuple, dict] = {}

    def merge(tag, base):
        if tag not in merged:
            merged[tag] = base
            out.append(base)
        return merged[tag]

    for _, key, value in pairs:
        s = _split(key)
        if key.endswith(".ipv6_addrs"):
            if not isinstance(value, str):
                raise Unsupported(f"the value for {key} has the wrong type")
            try:
                addrs = json.loads(canonical_ipv6_addrs(value))
            except (ValueError, TypeError, AttributeError):
                raise Unsupported(f"the value for {key} is not an address list") from None
            out.append({"a": "port.ipv6_addrs", "port": s[1], "v": addrs, "k": key})
            continue
        _check_value(key, value)
        if s[0] == "host":
            out.append({"a": "host." + s[1], "v": value})
        elif s[0] == "port":
            if s[2] in ("ip", "mask"):
                merge(("ipmask", s[1]), {"a": "port.ipmask", "port": s[1]})[s[2]] = value
            elif s[2] in _PORT_SIMPLE:
                out.append({"a": "port." + s[2], "port": s[1], "v": value})
            else:
                raise Unsupported(f"can't set {key}")
        elif s[1] == "dhcp" and s[3] == "enabled":
            out.append({"a": "dhcp.enabled", "port": s[2], "v": value})
        elif s[1] == "dhcp":
            if s[5] not in _POOL_SETTABLE:
                raise Unsupported(f"Packet Tracer has no setter for DHCP pool {s[5]}")
            merge(("pool", s[2], s[4]), {"a": "dhcp.pool", "port": s[2], "pool": s[4], "fields": {}})["fields"][s[5]] = value
        elif s[1] == "dns" and s[2] in ("a", "cname"):
            out.append({"a": "dns." + s[2], "name": s[3], "v": value})
        elif s[1] == "http" and s[2] == "page":
            out.append({"a": "http.page", "name": s[3], "v": value, "k": key})
        elif s[1] == "ftp" and s[2] == "user":
            merge(("ftp", s[3]), {"a": "ftp.user", "user": s[3]})[s[4]] = value
        elif s[1] == "email" and s[2] == "account":
            out.append({"a": "email.account", "user": s[3], "v": value, "k": key})
        elif (s[1], s[2]) in _SIMPLE_SVC:
            out.append({"a": _SIMPLE_SVC[(s[1], s[2])], "v": value})
        else:
            raise Unsupported(f"can't set {key}")
    return out


def remove_actions(keys) -> list[dict]:
    """Keys of list entries -> remove actions. Web pages (S14) and email accounts (no remove
    method) can't be removed: Unsupported, so nothing is sent."""
    out: list[dict] = []
    seen: set = set()
    for key in keys:
        s = _split(key)
        if s[:2] == ["svc", "dns"] and s[2] in ("a", "cname"):
            tag = ("dns", s[2], s[3])
            act = {"a": "rm.dns." + s[2], "name": s[3], "k": key}
        elif s[:3] == ["svc", "ftp", "user"]:
            tag = ("ftp", s[3])
            act = {"a": "rm.ftp.user", "user": s[3]}
        elif s[:2] == ["svc", "dhcp"] and len(s) == 6:
            tag = ("pool", s[2], s[4])
            act = {"a": "rm.dhcp.pool", "port": s[2], "pool": s[4]}
        elif s[:3] == ["svc", "http", "page"]:
            raise Unsupported("Packet Tracer can't delete a web page; only rewind can")
        elif s[:3] == ["svc", "email", "account"]:
            raise Unsupported("Packet Tracer can't remove an email account; only rewind can")
        else:
            raise Unsupported(f"{key} is a setting, not a list entry: it can't be removed")
        if tag not in seen:
            seen.add(tag)
            out.append(act)
    return out


def split_steps(commands) -> list[list]:
    """(mode, line) pairs grouped into plan steps: a step starts at each "global" line and
    takes every "" line after it (plan.to_commands: one step = one global line + its block)."""
    steps: list[list] = []
    for pair in commands:
        if not steps or pair[0] == "global":
            steps.append([])
        steps[-1].append(pair)
    return steps


def chunk_commands(commands, size: int) -> list[list]:
    """Chunks of at most `size` lines that only break BEFORE a "global" line, so a parent
    line is never separated from its children (defect 8). A single step longer than
    `size` stays whole in its own chunk."""
    chunks: list[list] = []
    for step in split_steps(commands):
        if chunks and len(chunks[-1]) + len(step) <= size:
            chunks[-1].extend(step)
        else:
            chunks.append(list(step))
    return chunks


# The op body runs inside `(function(){ ... return R; })()`, so `return` is safe whatever
# guarded() wraps it in. R.touched marks that something may have changed.
_OP = r"""
reportResult((function () {
var A = %(args)s;
var net = ipc.network(), aw = null, lw = null;
function W() { if (!lw) { if (!aw) { aw = ipc.appWindow(); } lw = aw.getActiveWorkspace().getLogicalWorkspace(); } return lw; }
function AF() { if (!aw) { aw = ipc.appWindow(); } return aw.getActiveFile(); }
var R = {op_id: A.op_id, outcome: 'failed', detail: '', readback: [], touched: false};
var SECRETS = (A.secrets || []).slice();   // values never to echo in a detail
function scrub(t) { t = String(t); for (var i = 0; i < SECRETS.length; i++) { if (SECRETS[i]) {
  t = t.split(String(SECRETS[i])).join('<redacted>'); } } return t; }
function done(o, why) { R.outcome = o; R.detail = scrub(why); delete R.touched; return R; }
function noteIds() { return __list(W().getCanvasNoteIds()); }
function noteHere(id) { var L = noteIds(); for (var i = 0; i < L.length; i++) { if (String(L[i]) === id) { return true; } } return false; }
function peerOk(dd, port, want) {   // '' free, '*' anything, '<name>:<port>' that peer (and serial when known)
  var lv = __linkVal(dd, port); if (lv === null) { return null; }
  if (want === '*') { return lv !== ''; }
  if (lv !== want) { return false; }
  if (want !== '' && A.b_serial && A.b_name !== undefined && want === A.b_name + ':' + A.b_port) {
    var pd = __linkPeer(dd, port); return !!pd && __has(pd, 'getSerialNumber') && __S(pd.getSerialNumber()) === A.b_serial; }
  return true;
}
try {
  var d = null;
  if (A.dev !== null) {
    d = net.getDevice(A.dev);
    if (!d) { return done('refused-missing', 'no device with that name in the lab'); }
    if (A.guard.serial !== null) {
      var sn = __has(d, 'getSerialNumber') ? __S(d.getSerialNumber()) : '';
      if (sn !== A.guard.serial) { return done('refused-stale', 'a different device has that name now'); }
    }
  }
  var F0 = null;
  var HTTP_OFF_MSG = "turn the server's HTTP service on first, then undo again";
  if (A.actions) {   // pages are never touched while HTTP is off (PT crashes in getPage)
    var willOn = false;
    for (var hi = 0; hi < A.actions.length; hi++) {
      var ha = A.actions[hi];
      if (ha.a === 'http.enabled') { willOn = ha.v === true; }
      if (ha.a === 'http.page' && !willOn && !__httpOn(d)) { return done('failed', HTTP_OFF_MSG); }
    }
  }
  for (var gi = 0; gi < A.guard.expect.length; gi++) {
    var gk = A.guard.expect[gi][0], gv = A.guard.expect[gi][1];
    if (gk === 'config') {
      var hh = __cfgHash(d);
      if (hh === null || hh !== gv) { return done('refused-stale', 'the configuration changed since it was read'); }
    } else if (gk === 'description') {
      var af0 = AF(), cd = af0 ? __S(af0.getNetworkDescription()) : null;
      if (cd !== gv) { return done('refused-stale', 'the network description changed since it was read'); }
    } else if (gk.indexOf('note:') === 0) {
      var nid = gk.slice(5), nt = noteHere(nid) ? __S(W().getCanvasNoteText(nid)) : null;
      if (nt !== (gv === undefined ? null : gv)) { return done('refused-stale', 'that note changed since it was read'); }
    } else if (gk === 'vlans') {
      var vh = __vlanHash(d);
      if (vh === null || vh !== gv) { return done('refused-stale', 'the VLAN table changed since it was read'); }
    } else if (gk.indexOf('peer_link:') === 0) {
      var pr = gk.slice(10), pc = pr.lastIndexOf(':'), pd = pc > 0 ? net.getDevice(pr.slice(0, pc)) : null;
      if (!pd) { return done('refused-missing', 'the device at the other end is not in the lab'); }
      var pv = peerOk(pd, pr.slice(pc + 1), gv);
      if (pv === null) { return done('refused-missing', 'port ' + pr.slice(pc + 1) + ' not found'); }
      if (!pv) { return done('refused-stale', 'the cable on ' + pr.slice(pc + 1) + ' changed'); }
    } else if (gk.indexOf('name_free:') === 0) {
      var want = gk.slice(10), free = true;
      for (var ni = 0; ni < net.getDeviceCount(); ni++) { var nd = net.getDeviceAt(ni);
        if (String(nd.getName()) === want && (A.guard.serial === null ||
            !__has(nd, 'getSerialNumber') || __S(nd.getSerialNumber()) !== A.guard.serial)) { free = false; } }
      if (free !== (gv === true)) { return done('refused-stale', free ? 'that name is free now' : 'another device has that name now'); }
    } else if (gk.indexOf('link:') === 0) {
      var lk = peerOk(d, gk.slice(5), gv);
      if (lk === null) { return done('refused-missing', 'port ' + gk.slice(5) + ' not found'); }
      if (!lk) { return done('refused-stale', 'the cable on ' + gk.slice(5) + ' changed'); }
    } else {
      if (!F0) { F0 = __hostRead(d, true, A.touch); }
      if (__unreadCovers(F0, gk)) { return done('failed', 'could not read ' + gk + ' to check it'); }
      if (!__eqFact(gk, F0.f.hasOwnProperty(gk) ? F0.f[gk] : null, gv)) {
        return done('refused-stale', gk + ' changed since it was read'); }
    }
  }
%(body)s
} catch (e) {
  return done(R.touched ? 'partial' : 'failed', 'Packet Tracer error: ' + scrub(e).slice(0, 160));
}
})());
"""

_FACTS_BODY = r"""
  if (!F0) { F0 = __hostRead(d, true, A.touch); }
  var cur = F0.f, i, a;
  function has(k) { return cur.hasOwnProperty(k); }
  function port(n) { var p = d.getPort(n); if (!p) { throw new Error('no port ' + n); } return p; }
  function dhcp(n) { var dm = __proc(d, 'DhcpServerMain'); var s = dm ? dm.getDhcpServerProcessByPortName(n) : null;
    if (!s) { throw new Error('no DHCP service on ' + n); } return s; }
  function P(n) { var p = __proc(d, n); if (!p) { throw new Error('no ' + n + ' on this device'); } return p; }
  function dnsKey(t, n) { return 'svc.dns.' + t + '.' + __esc(n); }
  for (i = 0; i < A.actions.length; i++) {      // preflight: refuse before touching anything
    a = A.actions[i];
    if (a.a === 'http.page' && !__httpOn(d)) { continue; }   // HTTP turned on earlier in this op: checked again below
    if (a.k && __unreadCovers(F0, a.k)) { return done('failed', 'could not read ' + a.k + ' to change it'); }
    if (a.a === 'http.page' && !has(a.k)) { return done('failed', 'Packet Tracer can only change a web page that exists'); }
  }
  for (i = 0; i < A.actions.length; i++) {
    a = A.actions[i]; R.touched = true;
    switch (a.a) {
      case 'host.power': d.setPower(a.v); break;
      case 'host.gateway': P('HostIpProcess').setDefaultGateway(a.v); break;
      case 'host.dns': P('DnsClientProcess').setServerIp(a.v); break;
      case 'port.ipmask': (function () { var p = port(a.port);
        p.setIpSubnetMask(a.ip !== undefined ? a.ip : __S(p.getIpAddress()), a.mask !== undefined ? a.mask : __S(p.getSubnetMask())); })(); break;
      case 'port.power': port(a.port).setPower(a.v); break;
      case 'port.dhcp': port(a.port).setDhcpClientFlag(a.v); break;
      case 'port.ipv6': port(a.port).setIpv6Enabled(a.v); break;
      case 'port.ipv6_auto': port(a.port).setIpv6AddressAutoConfig(a.v); break;
      case 'port.ipv6_addrs': (function () { var p = port(a.port); p.removeAllIpv6Addresses();
        for (var j = 0; j < a.v.length; j++) { p.addIpv6Address(a.v[j].address, a.v[j].prefix, a.v[j].type || 0, false); } })(); break;
      case 'port.fw4': port(a.port).setInboundFirewallService(a.v); break;
      case 'port.fw6': port(a.port).setInboundIpv6FirewallService(a.v); break;
      case 'port.mtu': port(a.port).setIpMtu(a.v); break;
      case 'port.bw_auto': port(a.port).setBandwidthAutoNegotiate(a.v); break;
      case 'port.duplex_auto': port(a.port).setDuplexAutoNegotiate(a.v); break;
      case 'port.mac': port(a.port).setMacAddress(a.v); break;
      case 'dhcp.enabled': dhcp(a.port).setEnable(a.v); break;
      case 'dhcp.pool': (function () {   // order (API notes): network, mask (TWO args), router, dns, start, max
        var s = dhcp(a.port), pl = s.getPool(a.pool), f = a.fields;
        if (!pl) { s.addPool(a.pool); pl = s.getPool(a.pool); if (!pl) { throw new Error('the pool could not be created'); } }
        var keepMax = __N(pl.getMaxUsers());
        var net4 = f.network !== undefined ? f.network : __S(pl.getNetworkAddress());
        if (f.network !== undefined) { pl.setNetworkAddress(net4); }
        if (f.network !== undefined || f.mask !== undefined) {
          pl.setNetworkMask(net4, f.mask !== undefined ? f.mask : __S(pl.getSubnetMask())); }
        if (f.router !== undefined) { pl.setDefaultRouter(f.router); }
        if (f.dns !== undefined) { pl.setDnsServerIp(f.dns); }
        if (f.start !== undefined) { pl.setStartIp(f.start); }
        if (f.max !== undefined) { pl.setMaxUsers(f.max); } else if (f.start !== undefined) { pl.setMaxUsers(keepMax); }
      })(); break;
      case 'dns.enabled': P('DnsServerProcess').setEnable(a.v); break;
      case 'dns.a': (function () { var s = P('DnsServerProcess'), k = dnsKey('a', a.name);
        if (has(k)) { s.removeARecordFromNameServerDb(a.name, cur[k]); } s.addARecordToNameServerDb(a.name, a.v); })(); break;
      case 'dns.cname': (function () { var s = P('DnsServerProcess'), k = dnsKey('cname', a.name);
        if (has(k)) { s.removeCNAMEFromNameServerDb(a.name, cur[k]); } s.addCNAMEToNameServerDb(a.name, a.v); })(); break;
      case 'http.enabled': P('HttpServer').setEnable(a.v); break;
      case 'https.enabled': P('HttpsServer').setHttpsEnable(a.v); break;
      case 'http.page':
        if (!__httpOn(d)) { return done(R.touched && i > 0 ? 'partial' : 'failed', HTTP_OFF_MSG); }
        P('HttpServer').setPageContents(a.name, a.v); break;
      case 'ftp.enabled': P('FtpServer').setEnabled(a.v); break;
      case 'ftp.user': (function () { var m = P('FtpServer').getFtpUserAccountManager(), U = 'svc.ftp.user.' + __esc(a.user) + '.';
        var pw = a.password !== undefined ? a.password : (has(U + 'password') ? cur[U + 'password'] : '');
        var pm = a.perm !== undefined ? a.perm : (has(U + 'perm') ? cur[U + 'perm'] : '');
        SECRETS.push(pw);
        if (has(U + 'password') || has(U + 'perm')) { m.removeFtpUser(a.user); }
        m.addFtpUser(a.user, pw, pm); })(); break;
      case 'email.smtp': P('SmtpServer').setEnable(a.v); break;
      case 'email.pop3': P('Pop3Server').setEnable(a.v); break;
      case 'email.domain': P('SmtpServer').setServerDomainName(a.v); break;
      case 'email.account': P('EmailServer').addUser(a.user, a.v); break;
      case 'ntp.enabled': P('NtpServerProcess').setEnabled(a.v); break;
      case 'ntp.auth': P('NtpServerProcess').setNtpServerAuthentication(a.v); break;
      case 'ntp.key': P('NtpServerProcess').setKeyID(a.v); break;
      case 'ntp.md5': P('NtpServerProcess').setServerMd5Str(a.v); break;
      case 'syslog.enabled': P('SyslogServer').setEnable(a.v); break;
      case 'tftp.enabled': P('TftpServer').setEnabled(a.v); break;
      case 'radius.port': P('RadiusServerProcess').setPort(a.v); break;
      case 'rm.dns.a': (function () { var k = dnsKey('a', a.name);
        if (has(k)) { P('DnsServerProcess').removeARecordFromNameServerDb(a.name, cur[k]); } })(); break;
      case 'rm.dns.cname': (function () { var k = dnsKey('cname', a.name);
        if (has(k)) { P('DnsServerProcess').removeCNAMEFromNameServerDb(a.name, cur[k]); } })(); break;
      case 'rm.ftp.user': P('FtpServer').getFtpUserAccountManager().removeFtpUser(a.user); break;
      case 'rm.dhcp.pool': dhcp(a.port).removePool(a.pool); break;
      default: throw new Error('unknown action ' + a.a);
    }
  }
  var F1 = __hostRead(d, true, A.keys), bad = [];
  for (i = 0; i < A.keys.length; i++) {
    var k = A.keys[i];
    if (F1.f.hasOwnProperty(k)) { R.readback.push([k, F1.f[k]]); }
    if (__unreadCovers(F1, k)) { bad.push(k); }
  }
  for (i = 0; i < A.want.length; i++) {
    var wk = A.want[i][0], wv = A.want[i][1];
    if (wv === null ? F1.f.hasOwnProperty(wk) : !__eqFact(wk, F1.f.hasOwnProperty(wk) ? F1.f[wk] : null, wv)) {
      if (bad.indexOf(wk) < 0) { bad.push(wk); } }
  }
  return bad.length ? done('partial', 'did not take: ' + bad.join(', ')) : done('applied', '');
"""

_IOS_BODY = r"""
  var L = A.cmds, ok = 0, rej = -1, st = 0;
  for (var i = 0; i < L.length; i++) {
    var r = d.enterCommand(L[i][1], L[i][0]); var s = Number(r.first);
    if (s !== 0) { rej = i; st = s; break; }
    ok++; R.touched = true;
  }
  R.readback.push(['config', __cfgHash(d)], ['typed', ok]);
  var vh = __vlanHash(d); if (vh !== null) { R.readback.push(['vlans', vh]); }
  if (rej >= 0) { R.readback.push(['rejected', rej], ['status', st]);
    return done(ok ? 'partial' : 'failed', 'line ' + (rej + 1) + ' of ' + L.length + ' was rejected (status ' + st + ')'); }
  return done('applied', '');
"""

_LINK_CREATE_BODY = r"""
  var p = d.getPort(A.port); if (!p) { return done('refused-missing', 'port ' + A.port + ' not found'); }
  if (p.getLink()) { return done('refused-stale', 'port ' + A.port + ' has a cable now'); }
  var d2 = net.getDevice(A.b_name); if (!d2) { return done('refused-missing', 'the other device is not in the lab'); }
  if (A.b_serial && !(__has(d2, 'getSerialNumber') && __S(d2.getSerialNumber()) === A.b_serial)) {
    return done('refused-stale', 'a different device has the other end\'s name now'); }
  var p2 = d2.getPort(A.b_port); if (!p2) { return done('refused-missing', 'port ' + A.b_port + ' not found'); }
  if (p2.getLink()) { return done('refused-stale', 'port ' + A.b_port + ' has a cable now'); }
  R.touched = true;
  W().createLink(A.dev, A.port, A.b_name, A.b_port, A.cable);
  var lv = __linkVal(d, A.port), l = p.getLink(), cab = l ? __S(l.getConnectionType()) : '';
  R.readback.push(['link:' + A.port, lv], ['cable', cab]);
  if (lv === A.b_name + ':' + A.b_port && cab === A.cable_read && peerOk(d, A.port, lv)) { return done('applied', ''); }
  return done(lv === '' ? 'failed' : 'partial', lv === '' ? 'no cable was created' : 'the cable is not the one asked for');
"""

_LINK_DELETE_BODY = r"""
  var lv = __linkVal(d, A.port);
  if (lv === null) { return done('refused-missing', 'port ' + A.port + ' not found'); }
  if (lv === '') { return done('refused-missing', 'no cable on ' + A.port); }
  var cut = lv.lastIndexOf(':'), pn = lv.slice(0, cut), pp = lv.slice(cut + 1);
  R.touched = true;
  if (__has(W(), 'deleteLink')) { W().deleteLink(A.dev, A.port); } else { d.getPort(A.port).deleteLink(); }
  var here = __linkVal(d, A.port), d2 = net.getDevice(pn), there = d2 ? __linkVal(d2, pp) : '';
  R.readback.push(['link:' + A.port, here]);
  return (here === '' && there === '') ? done('applied', '') : done('partial', 'a cable end is still plugged in');
"""

_DEVICE_REMOVE_BODY = r"""
  R.touched = true;
  W().removeDevice(A.dev);
  function mine(x) { return String(x.getName()) === A.dev && (A.guard.serial === null ||
                     (__has(x, 'getSerialNumber') && __S(x.getSerialNumber()) === A.guard.serial)); }
  var present = false, links = 0, i;
  for (i = 0; i < net.getDeviceCount(); i++) { if (mine(net.getDeviceAt(i))) { present = true; } }
  for (i = 0; i < net.getLinkCount(); i++) { try { var l = net.getLinkAt(i);
    if (mine(l.getPort1().getOwnerDevice()) || mine(l.getPort2().getOwnerDevice())) { links++; } } catch (e) {} }
  R.readback.push(['present', present], ['links', links]);
  return (!present && !links) ? done('applied', '') : done('partial', present ? 'the device is still there' : 'a cable is still there');
"""

_DEVICE_RENAME_BODY = r"""
  if (A.new_name === A.dev) { R.readback.push(['name', __S(d.getName())]); return done('applied', ''); }
  if (net.getDevice(A.new_name)) { return done('refused-stale', 'another device already has that name'); }
  R.touched = true;
  d.setName(A.new_name);
  var nw = net.getDevice(A.new_name), nm = __S(d.getName());
  R.readback.push(['name', nm]);
  return (nw && nm === A.new_name && !net.getDevice(A.dev)) ? done('applied', '') : done('partial', 'the new name did not take');
"""

_DEVICE_MOVE_BODY = r"""
  R.touched = true;
  d.moveToLocation(A.x, A.y);
  var x = Number(d.getXCoordinate()), y = Number(d.getYCoordinate());
  R.readback.push(['x', x], ['y', y]);
  return (x === A.x && y === A.y) ? done('applied', '') : done('partial', 'Packet Tracer put it somewhere else');
"""

_DEVICE_POWER_BODY = r"""
  R.touched = true;
  d.setPower(A.on);
  var pw = __B(d.getPower());
  R.readback.push(['power', pw]);
  return pw === A.on ? done('applied', '') : done('partial', 'the power did not change');
"""


_NOTE_ADD_BODY = r"""
  R.touched = true;
  var id = __S(W().addNote(A.x, A.y, 0, A.text));
  var t = noteHere(id) ? __S(W().getCanvasNoteText(id)) : null;
  R.readback.push(['note_id', id], ['text', t]);
  return t === A.text ? done('applied', '') : done(t === null ? 'failed' : 'partial', 'the note did not come back as asked');
"""

_NOTE_REMOVE_BODY = r"""
  if (!noteHere(A.note_id)) { return done('refused-missing', 'that note is not on the canvas'); }
  R.touched = true;
  W().removeCanvasItem(A.note_id);
  var still = noteHere(A.note_id);
  R.readback.push(['present', still]);
  return still ? done('partial', 'the note is still there') : done('applied', '');
"""

_NOTE_CHANGE_BODY = r"""
  if (!noteHere(A.note_id)) { return done('refused-missing', 'that note is not on the canvas'); }
  R.touched = true;
  W().changeNoteText(A.note_id, A.text);
  var t = __S(W().getCanvasNoteText(A.note_id));
  R.readback.push(['text', t]);
  return t === A.text ? done('applied', '') : done('partial', 'the note text did not change');
"""

_DESCRIPTION_BODY = r"""
  var f = AF(); if (!f) { return done('refused-missing', 'no lab file is open'); }
  R.touched = true;
  f.setNetworkDescription(A.text);
  var t = __S(f.getNetworkDescription());
  R.readback.push(['description', t]);
  return t === A.text ? done('applied', '') : done('partial', 'the description did not change');
"""


def _cable(value) -> tuple[int, str]:
    """(enum for createLink, what PT reads that cable back as)."""
    if isinstance(value, bool):
        raise Unsupported("cable type is not a number")
    if isinstance(value, int):
        enum = value
    else:
        text = str(value).strip()
        if text in CREATE_FOR_READ:
            enum = CREATE_FOR_READ[text]
        elif text.isdigit():
            enum = int(text)
        else:
            raise Unsupported("cable type is not a number")
    return enum, READ_FOR_CREATE.get(enum, str(enum))


def _num(value, what: str):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Unsupported(f"{what} is not a number")
    return int(value) if float(value).is_integer() else value


def op_js(op) -> str:
    """The JS for one Op (to be wrapped by guard.guarded). Raises Unsupported, before
    anything is sent, for what PT can't do."""
    kind, a = op.kind, dict(op.args or {})
    canvas = kind in CANVAS_KINDS
    args: dict = {"op_id": op.op_id, "dev": None if canvas else op.device_name,
                  "guard": {"serial": op.guard.serial,
                            "expect": [[k, v] for k, v in op.guard.expect]}}
    if not canvas and (not isinstance(op.device_name, str) or not op.device_name):
        raise Unsupported("the op names no device")
    if kind == "set_facts":
        facts = [list(p) for p in a.get("facts", [])]
        args["actions"] = set_actions(facts)
        args["keys"] = [k for k, _ in facts]
        args["want"] = [[k, canonical_ipv6_addrs(v) if k.endswith(".ipv6_addrs") else v] for k, v in facts]
        body = _FACTS_BODY
    elif kind == "remove_facts":
        keys = list(a.get("keys", []))
        args["actions"] = remove_actions(keys)
        args["keys"] = keys
        args["want"] = [[k, None] for k in keys]
        body = _FACTS_BODY
    elif kind == "ios_commands":
        cmds = [[str(m), str(c)] for m, c in a.get("commands", [])]
        if any(m not in ("global", "") for m, _ in cmds):
            raise Unsupported("a command has an unknown mode")
        args["cmds"] = cmds
        body = _IOS_BODY
    elif kind == "link_create":
        enum, read = _cable(a.get("cable"))
        b_serial = a.get("b_serial")
        args.update(b_serial=str(b_serial) if b_serial else None)
        args.update(port=str(a["a_port"]), b_name=str(a["b_name"]), b_port=str(a["b_port"]),
                    cable=enum, cable_read=read)
        body = _LINK_CREATE_BODY
    elif kind == "link_delete":
        args["port"] = str(a["a_port"])
        body = _LINK_DELETE_BODY
    elif kind == "device_remove":
        body = _DEVICE_REMOVE_BODY
    elif kind == "device_rename":
        new = a.get("new_name")
        if not isinstance(new, str) or not new.strip():
            raise Unsupported("the new name is empty")
        args["new_name"] = new
        body = _DEVICE_RENAME_BODY
    elif kind == "device_move":
        args.update(x=_num(a.get("x"), "x"), y=_num(a.get("y"), "y"))
        body = _DEVICE_MOVE_BODY
    elif kind == "device_power":
        args["on"] = bool(a.get("on"))
        body = _DEVICE_POWER_BODY
    elif kind == "note_add":
        args.update(text=str(a.get("text", "")), x=_num(a.get("x"), "x"), y=_num(a.get("y"), "y"))
        body = _NOTE_ADD_BODY
    elif kind == "note_remove":
        args["note_id"] = str(a["note_id"])
        body = _NOTE_REMOVE_BODY
    elif kind == "note_change":
        args.update(note_id=str(a["note_id"]), text=str(a.get("text", "")))
        body = _NOTE_CHANGE_BODY
    elif kind == "description_set":
        args["text"] = str(a.get("text", ""))
        body = _DESCRIPTION_BODY
    else:
        raise Unsupported(f"unknown operation {kind}")
    # Targeted reads (guards and set/remove): only the keys this op checks or changes.
    touch = [k for k, _ in op.guard.expect if spec_for(k) is not None] + list(args.get("keys", ()))
    for act in args.get("actions", ()):
        if act["a"] in ("ftp.user", "rm.ftp.user"):
            u = "svc.ftp.user." + escape_name(act["user"]) + "."
            touch += [u + "password", u + "perm"]
    args["touch"] = sorted(set(touch))
    args["secrets"] = _secret_values(op)
    return LIB + _OP % {"args": _js(args), "body": body}


def _secret_values(op) -> list:
    """Secret values in the op's args: the JS replaces them in any detail it builds."""
    out = []
    if op.kind == "set_facts":
        for k, v in op.args.get("facts", ()):
            spec = spec_for(k)
            if (spec is None or spec.secret) and isinstance(v, str) and v:
                out.append(v)
    return out


__all__ = ["LIB", "MODES_JS", "Unsupported", "canonical_ipv6_addrs", "chunk_commands", "coerce_fact",
           "config_fnv", "vlans_fnv", "escape_name", "fact_type", "op_js", "read_lab_js", "remove_actions",
           "set_actions", "split_steps"]
