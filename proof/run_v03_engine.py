"""Proof for 0.3's engine: real Packet Tracer, driven by the real facts/topology/PT/apply code.

For every case a scripted student changes the lab the way the GUI does (the same
setters PT's Desktop/Config tabs and canvas use); the change is computed exactly as the
watcher does (facts.diff / topology.diff on two whole-lab reads), then undone through
apply.restore_facts / apply.apply_topology, and the lab must read back EXACTLY as before
(every non-volatile setting; every device, cable, note and the description).
Also: two full reads of an unchanged lab must produce no phantom changes, and the full
read's time and size are reported.
Throwaway store; reopens labs/test-lab.pkt at the end.
Usage: python proof/run_v03_engine.py   ->  proof/results/<date>-v0.3-engine.md
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from ciscopktrewind import facts as F
from ciscopktrewind import topology as T
from ciscopktrewind.apply import apply_topology, restore_facts
from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[1]
LOG: list[str] = []
CHECKS: list[tuple[str, bool]] = []
PRE = ("var net=ipc.network(),aw=ipc.appWindow(),lw=aw.getActiveWorkspace().getLogicalWorkspace(),"
       "pc=net.getDevice('PC1'),sv=net.getDevice('SRV1'),pp=pc?pc.getPort('FastEthernet0'):null;")


def say(text: str) -> None:
    print(text, flush=True)
    LOG.append(text)


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    say(f"CHECK {'PASS' if ok else 'FAIL'}: {name}" + (f"\n      {detail}" if detail and not ok else ""))


class Lab:
    def __init__(self):
        self.send = pt_bridge.connect()
        self.pt = PTLab(self.send, timeout=60)

    def js(self, body: str):
        raw = self.send(PRE + "try{" + body + "}catch(e){reportResult('ERR '+e);}", 60)
        if raw is None or str(raw).startswith(("ERR", "PT_ERROR")):
            raise RuntimeError(f"student action failed: {raw}")
        return raw

    def read(self, tier="full"):
        return self.pt.read_lab(tier=tier)


def host(state, name):
    for n, st in state.hosts:
        if n == name:
            return st
    raise KeyError(name)


def stable(facts):
    """Facts without the volatile keys of that same state."""
    vol = F.volatile_keys(facts)
    return {k: v for k, v in facts if k not in vol}


def facts_case(lab, store, name, device, action_js, setup_js=None):
    if setup_js:
        lab.js(setup_js + "reportResult('1');")
    before = lab.read()
    lab.js(action_js + "reportResult('1');")
    after = lab.read()
    b, a = host(before, device), host(after, device)
    changes = F.diff(b.facts, a.facts, a.unread)
    say(f"  {name}: {F.describe(changes) if changes else '(no change seen)'}")
    if not changes:
        check(f"{name}: the change is seen", False)
        return
    r = restore_facts(lab.pt, device, changes, store, key=None)
    final = host(lab.read(), device)
    same = stable(final.facts) == stable(b.facts)
    diff = [k for k in set(stable(b.facts)) | set(stable(final.facts))
            if stable(b.facts).get(k) != stable(final.facts).get(k)]
    check(f"{name}: undo -> {r.outcome}, device reads exactly as before", r.ok and same,
          f"outcome {r.outcome} {r.detail}; differs: {diff[:6]}")


def topo_case(lab, name, action_js, setup_js=None):
    if setup_js:
        lab.js(setup_js + "reportResult('1');")
    before = lab.read(tier="fast")
    lab.js(action_js + "reportResult('1');")
    after = lab.read(tier="fast")
    changes = T.diff(before.topology, after.topology)
    say(f"  {name}: {'; '.join(T.describe(c) for c in changes) or '(no change seen)'}")
    if not changes:
        check(f"{name}: the change is seen", False)
        return
    outcomes = [apply_topology(lab.pt, c) for c in reversed(changes)]
    final = lab.read(tier="fast")
    left = T.diff(before.topology, final.topology)
    check(f"{name}: undo -> {[o.outcome for o in outcomes]}, canvas reads exactly as before",
          all(o.ok for o in outcomes) and not left,
          f"{[o.detail for o in outcomes]}; still different: {[T.describe(c) for c in left]}")


def main() -> int:
    say(f"# ciscopktrewind 0.3 engine proof, {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n")
    lab = Lab()
    store = SnapshotStore(Path(tempfile.mkdtemp()) / "store")
    try:
        # --- no phantom changes, cost of a full read ------------------------------------
        t0 = time.time(); s1 = lab.read(); t1 = time.time(); s2 = lab.read()
        size = len(json.dumps([[n, list(st.facts)] for n, st in s1.hosts]))
        phantom = [(n, F.describe(F.diff(host(s1, n).facts, st.facts, st.unread))) for n, st in s2.hosts
                   if F.diff(host(s1, n).facts, st.facts, st.unread)]
        tphantom = T.diff(s1.topology, s2.topology)
        say(f"Full read: {len(s1.hosts)} hosts, {len(s1.topology.devices)} devices, "
            f"{len(s1.topology.links)} cables, {len(s1.topology.notes)} notes; {1000 * (t1 - t0):.0f} ms; "
            f"facts {size / 1024:.1f} KB; complete={s1.complete}; errors={list(s1.errors)[:3]}")
        check("two reads of an unchanged lab: no phantom settings changes", not phantom, str(phantom))
        check("two reads of an unchanged lab: no phantom canvas changes", not tphantom,
              str([T.describe(c) for c in tphantom]))
        check("the full read is complete", s1.complete, str(s1.errors))

        say("\n## PC and server settings")
        facts_case(lab, store, "PC1 IP and mask", "PC1", "pp.setIpSubnetMask('10.9.9.9','255.0.0.0');")
        facts_case(lab, store, "PC1 gateway", "PC1", "pc.getProcess('HostIpProcess').setDefaultGateway('192.168.1.254');")
        facts_case(lab, store, "PC1 DNS server", "PC1", "pc.getProcess('DnsClientProcess').setServerIp('8.8.4.4');")
        facts_case(lab, store, "PC1 static -> DHCP", "PC1", "pp.setDhcpClientFlag(true);")
        facts_case(lab, store, "PC1 IPv6 on + address", "PC1",
                   "pp.setIpv6Enabled(true);pp.addIpv6Address('2001:DB8::9',64,0,false);")
        facts_case(lab, store, "PC1 firewall on", "PC1", "pp.setInboundFirewallService(true);")
        facts_case(lab, store, "PC1 MTU", "PC1", "pp.setIpMtu(1400);")
        facts_case(lab, store, "PC1 port power off", "PC1", "pp.setPower(false);")
        facts_case(lab, store, "SRV1 DNS record added", "SRV1",
                   "sv.getProcess('DnsServerProcess').addARecordToNameServerDb('lab.test','192.168.1.10');")
        facts_case(lab, store, "SRV1 DNS record removed", "SRV1",
                   "sv.getProcess('DnsServerProcess').removeARecordFromNameServerDb('lab.test','192.168.1.10');",
                   setup_js="sv.getProcess('DnsServerProcess').addARecordToNameServerDb('lab.test','192.168.1.10');")
        facts_case(lab, store, "SRV1 DNS alias added", "SRV1",
                   "sv.getProcess('DnsServerProcess').addCNAMEToNameServerDb('www.lab.test','lab.test');")
        facts_case(lab, store, "SRV1 DNS service on", "SRV1", "sv.getProcess('DnsServerProcess').setEnable(true);")
        facts_case(lab, store, "SRV1 FTP user added", "SRV1",
                   "sv.getProcess('FtpServer').getFtpUserAccountManager().addFtpUser('student','s3cret','RL');")
        facts_case(lab, store, "SRV1 FTP user removed", "SRV1",
                   "sv.getProcess('FtpServer').getFtpUserAccountManager().removeFtpUser('cisco');")
        facts_case(lab, store, "SRV1 web page edited", "SRV1",
                   "sv.getProcess('HttpServer').setPageContents('helloworld.html','<html>changed</html>');")
        facts_case(lab, store, "SRV1 HTTP off", "SRV1", "sv.getProcess('HttpServer').setEnable(false);")
        facts_case(lab, store, "SRV1 NTP auth + key", "SRV1",
                   "var n=sv.getProcess('NtpServerProcess');n.setNtpServerAuthentication(true);n.setKeyID(7);n.setServerMd5Str('labkey');")
        facts_case(lab, store, "SRV1 Syslog off", "SRV1", "sv.getProcess('SyslogServer').setEnable(false);")
        facts_case(lab, store, "SRV1 email domain", "SRV1", "sv.getProcess('SmtpServer').setServerDomainName('lab.test');")
        facts_case(lab, store, "SRV1 RADIUS port", "SRV1", "sv.getProcess('RadiusServerProcess').setPort(1812);")
        facts_case(lab, store, "SRV1 DHCP pool added", "SRV1",
                   "var s=sv.getProcess('DhcpServerMain').getDhcpServerProcessByPortName('FastEthernet0');"
                   "s.addPool('lab');var p=s.getPool('lab');p.setNetworkAddress('192.168.50.0');"
                   "p.setNetworkMask('192.168.50.0','255.255.255.0');p.setDefaultRouter('192.168.50.1');"
                   "p.setStartIp('192.168.50.10');p.setMaxUsers(20);")
        facts_case(lab, store, "SRV1 DHCP pool edited", "SRV1",
                   "var s=sv.getProcess('DhcpServerMain').getDhcpServerProcessByPortName('FastEthernet0');"
                   "var p=s.getPool('lab');p.setDefaultRouter('192.168.50.254');p.setStartIp('192.168.50.100');p.setMaxUsers(5);",
                   setup_js="var s=sv.getProcess('DhcpServerMain').getDhcpServerProcessByPortName('FastEthernet0');"
                   "s.addPool('lab');var p=s.getPool('lab');p.setNetworkAddress('192.168.50.0');"
                   "p.setNetworkMask('192.168.50.0','255.255.255.0');p.setDefaultRouter('192.168.50.1');"
                   "p.setStartIp('192.168.50.10');p.setMaxUsers(20);")

        say("\n## Canvas")
        topo_case(lab, "cable PC1 unplugged", "pp.deleteLink();")
        topo_case(lab, "cable plugged in", "lw.createLink('PC1','FastEthernet0','SW1','FastEthernet0/7',8100);",
                  setup_js="pp.deleteLink();")
        topo_case(lab, "PC1 renamed", "pc.setName('Lab-PC');")
        topo_case(lab, "SRV1 moved", "sv.moveToLocation(sv.getXCoordinate()+150, sv.getYCoordinate()+80);")
        topo_case(lab, "PC1 powered off", "pc.setPower(false);")
        topo_case(lab, "PC9 added and cabled",
                  "var n=lw.addDevice(8,'PC-PT',650,450);net.getDevice(n).setName('PC9');"
                  "lw.createLink('PC9','FastEthernet0','SW1','FastEthernet0/9',8100);")
        topo_case(lab, "console cable added", "lw.createLink('PC1','RS 232','R1','Console',8108);")
        topo_case(lab, "note added", "lw.addNote(120,120,0,'check VLAN 30');")
        topo_case(lab, "note text changed", "var L=lw.getCanvasNoteIds();lw.changeNoteText(L[L.length-1],'changed');",
                  setup_js="lw.addNote(140,140,0,'original note');")
        topo_case(lab, "note removed", "var L=lw.getCanvasNoteIds();lw.removeCanvasItem(L[L.length-1]);",
                  setup_js="lw.addNote(160,160,0,'to be removed');")
        topo_case(lab, "lab description changed", "aw.getActiveFile().setNetworkDescription('changed by student');")
    finally:
        try:
            lab.pt.open_file(str(ROOT / "labs" / "test-lab.pkt"))
        finally:
            lab.send.close()

    passed = sum(ok for _, ok in CHECKS)
    say(f"\nRESULT: {passed}/{len(CHECKS)} checks passed")
    res = ROOT / "proof" / "results" / f"{datetime.now(timezone.utc):%Y-%m-%d}-v0.3-engine.md"
    res.write_text("\n".join(["```"] + LOG + ["```"]) + "\n")
    say(f"report: {res}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
