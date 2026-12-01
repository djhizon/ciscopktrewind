"""Package E: a fake Packet Tracer in JS, so the generated JS really runs (under node).

`NodePT(spec)` is a `send_and_wait` callable: each call runs the JS against a mock lab
built from `spec` and keeps the lab's state between calls (the state round-trips as
JSON). Skipped when node isn't installed. Other test_e_* files import from here.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess

import pytest

NODE = shutil.which("node") or ("/Users/dj/.local/bin/node" if os.path.exists("/Users/dj/.local/bin/node") else None)
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")

MOCK = r"""
function makePT(S) {
  function findDev(n) { for (var i = 0; i < S.devices.length; i++) { if (S.devices[i].name === n) { return S.devices[i]; } } return null; }
  function linkOn(dn, pn) { for (var i = 0; i < S.links.length; i++) { var l = S.links[i];
    if ((l.a[0] === dn && l.a[1] === pn) || (l.b[0] === dn && l.b[1] === pn)) { return l; } } return null; }
  function devObj(D) { if (!D) { return null; } if (D.boom) { return {getName: function () { return D.name; },
    getModel: function () { throw new Error('boom'); }}; }
    var o = {
      getName: function () { return D.name; }, setName: function (n) { S.links.forEach(function (l) {
        if (l.a[0] === D.name) { l.a[0] = n; } if (l.b[0] === D.name) { l.b[0] = n; } }); D.name = n; },
      getModel: function () { return D.model; }, getSerialNumber: function () { return D.serial; },
      getType: function () { return D.type; }, getHostName: function () { return D.name; },
      getXCoordinate: function () { return D.x; }, getYCoordinate: function () { return D.y; },
      moveToLocation: function (x, y) { D.x = x; D.y = y; return true; },
      getPower: function () { return D.power; }, setPower: function (b) { D.power = b; },
      isBooting: function () { return !!D.booting; }, getUpTime: function () { return 1000; },
      getPorts: function () { return Object.keys(D.ports || {}); },
      getPort: function (n) { return (D.ports && D.ports[n]) ? portObj(D, n) : null; },
      getProcess: function (n) { if (D.throwProc === n) { throw new Error('proc ' + n); } return procObj(D, n); }
    };
    if (D.type === 0 || D.type === 1 || D.type === 16) {
      o.enterCommand = function (cmd, mode) {
        if (cmd === 'show running-config') { return {first: 0, second: D.run}; }
        if (cmd === 'show startup-config') { return {first: 0, second: D.startup || ''}; }
        D.typed = D.typed || []; D.typed.push([mode, cmd]);
        if ((D.reject || []).indexOf(cmd) >= 0) { return {first: 2, second: '% Invalid input'}; }
        D.run += cmd + '\n'; return {first: 0, second: ''};
      };
      o.getCommandLine = function () { return {getOutput: function () { return 'con'; }, getPrompt: function () { return D.name + '#'; }}; };
      o.getProcess = function (n) { if (n === 'VlanManager' && D.vlans) { return {getVlanCount: function () { return D.vlans.length; },
        getVlanAt: function (i) { return {getVlanNumber: function () { return D.vlans[i][0]; }, getName: function () { return D.vlans[i][1]; }}; }}; } return null; };
    }
    if (D.odd) { delete o.getPower; delete o.getXCoordinate; delete o.getYCoordinate; }
    return o;
  }
  function portObj(D, n) { var P = D.ports[n];
    if (P.boom) { return {getIpAddress: function () { throw new Error('port boom'); }}; }
    function gs(f) { return function () { return P[f]; }; } function ss(f) { return function (v) { P[f] = v; }; }
    return {
      getName: function () { return n; }, getOwnerDevice: function () { return devObj(D); },
      getIpAddress: gs('ip'), getSubnetMask: gs('mask'), setIpSubnetMask: function (a, b) { P.ip = a; P.mask = b; },
      isDhcpClientOn: gs('dhcp'), setDhcpClientFlag: ss('dhcp'), isIpv6Enabled: gs('ipv6'), setIpv6Enabled: ss('ipv6'),
      isIpv6AddressAutoConfig: gs('ipv6_auto'), setIpv6AddressAutoConfig: function (v) { if (P.ipv6) { P.ipv6_auto = v; } },
      // Conservative (unmeasured on PT): IPv6 address setters do nothing on a port with IPv6 off.
      getIpv6Addresses: function () { return P.v6 || []; },
      removeAllIpv6Addresses: function () { if (!P.ipv6) { return false; } P.v6 = []; return true; },
      addIpv6Address: function (a, p, t, dup) { if (!P.ipv6) { return false; } P.v6 = P.v6 || [];
        P.v6.push({address: String(a).toUpperCase(), prefix: p, type: t}); return true; },
      isInboundFirewallOn: gs('fw4'), setInboundFirewallService: ss('fw4'),
      isInboundIpv6FirewallOn: gs('fw6'), setInboundIpv6FirewallService: ss('fw6'),
      getIpMtu: gs('mtu'), setIpMtu: ss('mtu'), isBandwidthAutoNegotiate: gs('bw_auto'), setBandwidthAutoNegotiate: ss('bw_auto'),
      isDuplexAutoNegotiate: gs('duplex_auto'), setDuplexAutoNegotiate: ss('duplex_auto'),
      getMacAddress: gs('mac'), setMacAddress: ss('mac'), isPowerOn: gs('power'), setPower: ss('power'),
      getLink: function () { var l = linkOn(D.name, n); return l ? linkObj(l) : null; },
      deleteLink: function () { var l = linkOn(D.name, n); if (l) { S.links.splice(S.links.indexOf(l), 1); } }
    };
  }
  function linkObj(l) { return {
    getClassName: function () { return l.cls || 'Cable'; }, getConnectionType: function () { return l.type; },
    getPort1: function () { return portObj(findDev(l.a[0]), l.a[1]); }, getPort2: function () { return portObj(findDev(l.b[0]), l.b[1]); }}; }
  function procObj(D, n) { var X = (D.procs || {})[n]; if (X === undefined) { return null; }
    switch (n) {
      case 'HostIpProcess': return {getDefaultGateway: function () { return X.gw; }, setDefaultGateway: function (v) { X.gw = v; }};
      case 'DnsClientProcess': return {getServerIp: function () { return X.ip; }, setServerIp: function (v) { X.ip = v; }};
      case 'DnsServerProcess': return {isEnabled: function () { return X.on; }, setEnable: function (b) { X.on = b; },
        getSizeOfNameServerDb: function () { return X.rr.length; }, getRrFromNameServerDbAt: function (i) { return X.rr[i]; },
        addARecordToNameServerDb: function (n, ip) { X.rr.push({name: n, ipAddress: ip, pduType: 'DnsRrA'}); },
        addCNAMEToNameServerDb: function (n, h) { X.rr.push({name: n, hostName: h, pduType: 'DnsRrCname'}); },
        removeARecordFromNameServerDb: function (n, ip) { X.rr = X.rr.filter(function (r) { return !(r.pduType === 'DnsRrA' && r.name === n && r.ipAddress === ip); }); },
        removeCNAMEFromNameServerDb: function (n, h) { X.rr = X.rr.filter(function (r) { return !(r.pduType === 'DnsRrCname' && r.name === n && r.hostName === h); }); }};
      case 'HttpServer': return {isEnabled: function () { return X.on; }, setEnable: function (b) { X.on = b; },
        // Real PT SEGFAULTS in getPage while HTTP is off: the mock records a crash (tests fail).
        getPage: function (p) { if (!X.on) { S.crashed = 'getPage while HTTP is off'; throw new Error('PT CRASHED'); }
          S.pageReads = (S.pageReads || 0) + 1; return X.pages[p]; },
        setPageContents: function (p, c) { if (!X.on) { S.crashed = 'setPageContents while HTTP is off'; throw new Error('PT CRASHED'); }
          if (X.pages[p] !== undefined) { X.pages[p] = c; } }};
      case 'HttpsServer': return {isHttpsEnabled: function () { return X.on; }, setHttpsEnable: function (b) { X.on = b; }};
      case 'FileManager': return {getFileSystem: function (p) { var L = Object.keys(D.procs.HttpServer.pages);
        return {getFileCount: function () { return L.length; }, getFileAt: function (i) { return {getName: function () { return L[i]; }}; }}; }};
      case 'FtpServer': return {isEnabled: function () { return X.on; }, setEnabled: function (b) { X.on = b; },
        getFtpUserAccountManager: function () { return {getUsersCount: function () { return X.users.length; },
          getUsernameAt: function (i) { return X.users[i][0]; }, getPasswordAt: function (i) { return X.users[i][1]; },
          getPermissionAt: function (i) { return X.users[i][2]; },
          removeFtpUser: function (u) { X.users = X.users.filter(function (r) { return r[0] !== u; }); },
          addFtpUser: function (u, p, m) { if (X.throwAdd) { throw new Error('bad user ' + u + ' ' + p + ' ' + m); }
            X.users.push([u, p, m]); }}; }};
      case 'SmtpServer': return {isEnabled: function () { return X.on; }, setEnable: function (b) { X.on = b; },
        getServerDomainName: function () { return X.domain; }, setServerDomainName: function (v) { X.domain = v; }};
      case 'Pop3Server': return {isEnabled: function () { return X.on; }, setEnable: function (b) { X.on = b; }};
      case 'EmailServer': return {getAllEmailAcctAsStrings: function () { return X.raw; },
        addUser: function (u, p) {   // S9: false (and no change) when the account exists
          var L = X.raw ? String(X.raw).split(',') : [];
          for (var i = 0; i < L.length; i++) { if (L[i].split(':')[0] === u) { return false; } }
          X.raw = X.raw ? X.raw + ',' + u + ':' + p : u + ':' + p; return true; }};
      case 'NtpServerProcess': return {isEnabled: function () { return X.on; }, setEnabled: function (b) { X.on = b; },
        getNtpServerAuthentication: function () { return X.auth; }, setNtpServerAuthentication: function (b) { X.auth = b; },
        getKeyId: function () { return X.key; }, setKeyID: function (v) { X.key = v; },
        getServerMd5Str: function () { return X.md5; }, setServerMd5Str: function (v) { X.md5 = v; }};
      case 'SyslogServer': return {isEnabled: function () { return X.on; }, setEnable: function (b) { X.on = b; }};
      case 'TftpServer': return {isEnabled: function () { return X.on; }, setEnabled: function (b) { X.on = b; }};
      case 'RadiusServerProcess': return {getPort: function () { return X.port; }, setPort: function (v) { X.port = v; }};
      case 'DhcpServerMain': return {getDhcpServerProcessByPortName: function (p) { var Y = X[p]; if (!Y) { return null; }
        function pool(pl) { return {getDhcpPoolName: function () { return pl.name; },
          getNetworkAddress: function () { return pl.network; }, setNetworkAddress: function (v) { pl.network = v; },
          getSubnetMask: function () { return pl.mask; }, setNetworkMask: function (n, m) { if (m === undefined) { throw new Error('Invalid arguments for IPC call'); } pl.network = n; pl.mask = m; },
          getDefaultRouter: function () { return pl.router; }, setDefaultRouter: function (v) { pl.router = v; },
          getDnsServerIp: function () { return pl.dns; }, setDnsServerIp: function (v) { pl.dns = v; },
          getStartIp: function () { return pl.start; }, setStartIp: function (v) { pl.start = v; },
          getEndIp: function () { return pl.end; },
          // API notes: setMaxUsers recomputes the end from the CURRENT start
          getMaxUsers: function () { return pl.max; }, setMaxUsers: function (v) { pl.max = v;
            var o = String(pl.start).split('.'); o[3] = String(Number(o[3]) + v - 1); pl.end = o.join('.'); }}; }
        return {isEnable: function () { return Y.on; }, setEnable: function (b) { Y.on = b; },
          getPoolCount: function () { return Y.pools.length; }, getPoolAt: function (i) { return pool(Y.pools[i]); },
          getPool: function (n) { for (var i = 0; i < Y.pools.length; i++) { if (Y.pools[i].name === n) { return pool(Y.pools[i]); } } return null; },
          addPool: function (n) { Y.pools.push({name: n, network: '0.0.0.0', mask: '0.0.0.0', router: '0.0.0.0', dns: '0.0.0.0', start: '0.0.0.0', max: 0}); },
          removePool: function (n) { Y.pools = Y.pools.filter(function (q) { return q.name !== n; }); }}; }};
    }
    return null;
  }
  var lw = {
    createLink: function (a, pa, b, pb, t) { if (t === 8102) { return false; } S.links.push({a: [a, pa], b: [b, pb], type: String(t === 8108 ? 8102 : t)}); return true; },
    deleteLink: function (a, pa) { var l = linkOn(a, pa); if (l) { S.links.splice(S.links.indexOf(l), 1); } },
    removeDevice: function (n) { var D = findDev(n); if (!D) { return; } S.devices.splice(S.devices.indexOf(D), 1);
      S.links = S.links.filter(function (l) { return l.a[0] !== n && l.b[0] !== n; }); },
    getCanvasNoteIds: function () { return S.notes.map(function (x) { return x.id; }); },
    getCanvasNoteText: function (id) { for (var i = 0; i < S.notes.length; i++) { if (S.notes[i].id === id) { return S.notes[i].text; } } return ''; },
    getCanvasItemX: function (id) { for (var i = 0; i < S.notes.length; i++) { if (S.notes[i].id === id) { return S.notes[i].x; } } return 0; },
    getCanvasItemY: function (id) { for (var i = 0; i < S.notes.length; i++) { if (S.notes[i].id === id) { return S.notes[i].y; } } return 0; },
    addNote: function (x, y, z, t) { var id = '{n' + (S.notes.length + 1) + '}'; S.notes.push({id: id, text: t, x: x, y: y}); return id; },
    changeNoteText: function (id, t) { for (var i = 0; i < S.notes.length; i++) { if (S.notes[i].id === id) { S.notes[i].text = t; } } },
    removeCanvasItem: function (id) { S.notes = S.notes.filter(function (x) { return x.id !== id; }); }
  };
  var file = {getNetworkDescription: function () { return S.desc; }, setNetworkDescription: function (t) { S.desc = t; },
              isActivityFile: function () { return !!S.pka; }, getSavedFilename: function () { return '/x.pkt'; }};
  return {
    network: function () { return {
      getDeviceCount: function () { return S.devices.length; }, getDeviceAt: function (i) { return devObj(S.devices[i]); },
      getDevice: function (n) { return devObj(findDev(n)); },
      getLinkCount: function () { return S.links.length; }, getLinkAt: function (i) { return linkObj(S.links[i]); }}; },
    appWindow: function () { return {getActiveWorkspace: function () { return {getLogicalWorkspace: function () { return lw; }}; },
      getActiveFile: function () { return file; }, isSimulationMode: function () { return !!S.sim; },
      isRealtimeMode: function () { return !S.sim; },
      fileSaveToBytes: function () { return [1, -1, 2, -128, 127]; }}; }
  };
}
"""

RUNNER = r"""
var fs = require('fs');
var S = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
var CODE = fs.readFileSync(process.argv[3], 'utf8');
var ipc = makePT(S), __OUT = null;
var __g = (new Function('ipc', 'reportResult', CODE));
try { __g(ipc, function (x) { __OUT = x; }); } catch (e) { __OUT = 'PT_ERROR: ' + e; }
process.stdout.write(JSON.stringify({out: __OUT, state: S}));
"""


def run_node(js: str, spec: dict, tmp_dir: str) -> tuple:
    """(what reportResult got, the lab state after)."""
    sp, cp, rp = (os.path.join(tmp_dir, n) for n in ("spec.json", "code.js", "run.js"))
    with open(sp, "w", encoding="utf-8") as f:
        json.dump(spec, f)
    with open(cp, "w", encoding="utf-8") as f:
        f.write(js)
    with open(rp, "w", encoding="utf-8") as f:
        f.write(MOCK + RUNNER)
    # node writes UTF-8; without encoding= Windows would decode it with the locale code page (cp1252).
    r = subprocess.run([NODE, rp, sp, cp], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert r.returncode == 0, r.stderr
    res = json.loads(r.stdout)
    assert not res["state"].get("crashed"), "Packet Tracer would have crashed: " + res["state"]["crashed"]
    return res["out"], res["state"]


def node_syntax_ok(js: str, tmp_dir: str) -> tuple[bool, str]:
    p = os.path.join(tmp_dir, "syntax.js")
    with open(p, "w", encoding="utf-8") as f:
        f.write("function __wrap(ipc, reportResult) {\n" + js + "\n}\n")
    r = subprocess.run([NODE, "--check", p], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=30)
    return r.returncode == 0, r.stderr


class NodePT:
    """send_and_wait over the mock lab; keeps state between calls."""

    def __init__(self, spec: dict, tmp_dir: str):
        self.state = copy.deepcopy(spec)
        self.tmp = str(tmp_dir)
        self.sent: list[str] = []

    def __call__(self, js: str, timeout: float):
        self.sent.append(js)
        out, self.state = run_node(js, self.state, self.tmp)
        return out


def fake_guarded(op_js: str, op_id: str, expires_at_ms: int) -> str:
    """What guard.guarded must do, minus the ledger: capture the op's object, report JSON."""
    return ("(function(){var __outer=reportResult;var __res=null;"
            "(function(){var reportResult=function(x){__res=x;};" + op_js + "})();"
            "__outer(JSON.stringify(__res));})();")


RUN = "hostname R1\n!\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.0.0.0\n!\nend\n"


def lab_spec() -> dict:
    """R1 (router), SW1 (switch), PC1 (static host), SRV1 (server with every service)."""
    port = {"ip": "192.168.1.50", "mask": "255.255.255.0", "dhcp": False, "ipv6": False, "ipv6_auto": False,
            "v6": [{"address": "2001:db8::1", "prefix": 64, "type": 0}], "fw4": False, "fw6": False, "mtu": 1500,
            "bw_auto": True, "duplex_auto": True, "mac": "0001.0002.0003", "power": True}
    return {
        "devices": [
            {"name": "R1", "model": "2911", "serial": "FTX1-", "type": 0, "x": 100, "y": 100, "power": True,
             "run": RUN, "ports": {"GigabitEthernet0/0": dict(port)}},
            {"name": "SW1", "model": "2960-24TT", "serial": "FOC2-", "type": 1, "x": 200, "y": 100, "power": True,
             "run": "hostname SW1\n", "vlans": [[1, "default"]], "ports": {"FastEthernet0/1": dict(port)}},
            {"name": "PC1", "model": "PC-PT", "serial": "PC1SER", "type": 8, "x": 300, "y": 200, "power": True,
             "ports": {"FastEthernet0": dict(port)},
             "procs": {"HostIpProcess": {"gw": "192.168.1.1"}, "DnsClientProcess": {"ip": "8.8.8.8"}}},
            {"name": "SRV1", "model": "Server-PT", "serial": "SRVSER", "type": 9, "x": 400, "y": 200, "power": True,
             "ports": {"FastEthernet0": dict(port, ip="192.168.1.10")},
             "procs": {"HostIpProcess": {"gw": "192.168.1.1"}, "DnsClientProcess": {"ip": "0.0.0.0"},
                       "DnsServerProcess": {"on": True, "rr": [
                           {"name": "lab.test", "ipAddress": "192.168.1.10", "pduType": "DnsRrA"},
                           {"name": "www.lab.test", "hostName": "lab.test", "pduType": "DnsRrCname"}]},
                       "HttpServer": {"on": True, "pages": {"index.html": "<html>hi</html>"}},
                       "HttpsServer": {"on": True}, "FileManager": {},
                       "FtpServer": {"on": True, "users": [["cisco", "cisco", "RWDNL"]]},
                       "SmtpServer": {"on": True, "domain": "lab.test"}, "Pop3Server": {"on": True},
                       "EmailServer": {"raw": "bob:pw1,amy:pw2"},
                       "NtpServerProcess": {"on": True, "auth": False, "key": 1, "md5": "k"},
                       "SyslogServer": {"on": True}, "TftpServer": {"on": True}, "RadiusServerProcess": {"port": 1645},
                       "DhcpServerMain": {"FastEthernet0": {"on": True, "pools": [
                           {"name": "serverPool", "network": "192.168.1.0", "mask": "255.255.255.0",
                            "router": "192.168.1.1", "dns": "0.0.0.0", "start": "192.168.1.100", "max": 50}]}}}},
            {"name": "Power Distribution Device0", "model": "Power Distribution Device", "serial": "", "type": 30,
             "x": 0, "y": 0, "power": True},
        ],
        "links": [{"a": ["PC1", "FastEthernet0"], "b": ["SW1", "FastEthernet0/1"], "type": "8100"}],
        "notes": [{"id": "{n1}", "text": "VLAN 10 here", "x": 10, "y": 20}],
        "desc": "Lab 3",
    }


@needs_node
def test_mock_runs_a_trivial_script(tmp_path):
    out, _ = run_node("reportResult(String(ipc.network().getDeviceCount()));", lab_spec(), str(tmp_path))
    assert out == "5"
