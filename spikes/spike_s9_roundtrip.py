"""Spike S9: can each PC/server setting be changed, read back, and put back exactly?

For every field: read the original, write a test value, read it (did the setter
work?), write the original back, read again (is it exactly restored?). Every call is
wrapped in try/catch (an uncaught error opens a modal in PT). Ends by reopening
labs/test-lab.pkt so the lab is left as found.
Usage: python spikes/spike_s9_roundtrip.py   (prints a PASS/FAIL table)
"""

import json
from pathlib import Path

from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[1]

# Each case: (name, device, read-js-expression, write-js-statement-with-V, test value)
PRE = ("var net=ipc.network(),pc=net.getDevice('PC1'),sv=net.getDevice('SRV1'),pp=pc.getPort('FastEthernet0'),"
       "sp=sv.getPort('FastEthernet0'),hip=pc.getProcess('HostIpProcess'),dc=pc.getProcess('DnsClientProcess'),"
       "dns=sv.getProcess('DnsServerProcess'),http=sv.getProcess('HttpServer'),https=sv.getProcess('HttpsServer'),"
       "ftp=sv.getProcess('FtpServer'),fm=ftp.getFtpUserAccountManager(),em=sv.getProcess('EmailServer'),"
       "smtp=sv.getProcess('SmtpServer'),pop=sv.getProcess('Pop3Server'),ntp=sv.getProcess('NtpServerProcess'),"
       "sl=sv.getProcess('SyslogServer'),tf=sv.getProcess('TftpServer'),rad=sv.getProcess('RadiusServerProcess');")
CASES = [
    ("PC ip+mask", "String(pp.getIpAddress())+'/'+String(pp.getSubnetMask())",
     "var a=V.split('/');pp.setIpSubnetMask(a[0],a[1]);", "10.9.9.9/255.0.0.0"),
    ("PC gateway", "String(hip.getDefaultGateway())", "hip.setDefaultGateway(V);", "192.168.1.254"),
    ("PC DHCP flag", "pp.isDhcpClientOn()", "pp.setDhcpClientFlag(V);", True),
    ("PC DNS server", "String(dc.getServerIp())", "dc.setServerIp(V);", "8.8.4.4"),
    ("PC IPv6 enabled", "pp.isIpv6Enabled()", "pp.setIpv6Enabled(V);", True),
    ("PC IPv6 auto-config", "pp.isIpv6AddressAutoConfig()", "pp.setIpv6AddressAutoConfig(V);", True),
    ("PC IPv6 addresses", "JSON.stringify(pp.getIpv6Addresses())",
     "var L=JSON.parse(V);pp.removeAllIpv6Addresses();for(var i=0;i<L.length;i++){pp.addIpv6Address(L[i].address,L[i].prefix,L[i].type||0,false);}",
     json.dumps([{"address": "2001:DB8::9", "prefix": 64, "type": 0}])),
    ("PC firewall v4", "pp.isInboundFirewallOn()", "pp.setInboundFirewallService(V);", True),
    ("PC firewall v6", "pp.isInboundIpv6FirewallOn()", "pp.setInboundIpv6FirewallService(V);", True),
    ("PC port MTU", "pp.getIpMtu()", "pp.setIpMtu(V);", 1400),
    ("PC port bandwidth auto", "pp.isBandwidthAutoNegotiate()", "pp.setBandwidthAutoNegotiate(V);", False),
    ("PC port duplex auto", "pp.isDuplexAutoNegotiate()", "pp.setDuplexAutoNegotiate(V);", False),
    ("PC port MAC", "String(pp.getMacAddress())", "pp.setMacAddress(V);", "0001.0002.0003"),
    ("PC port power", "pp.isPowerOn()", "pp.setPower(V);", False),
    ("PC name", "String(pc.getName())", "pc.setName(V);", "PC1-renamed"),
    ("PC position", "pc.getXCoordinate()+','+pc.getYCoordinate()",
     "var a=V.split(',');pc.moveToLocation(Number(a[0]),Number(a[1]));", "123,456"),
    ("PC power", "pc.getPower()", "pc.setPower(V);", False),
    ("SRV DNS service", "dns.isEnabled()", "dns.setEnable(V);", True),
    ("SRV DNS records", "(function(){var r=[];for(var i=0;i<dns.getSizeOfNameServerDb();i++){r.push(JSON.parse(JSON.stringify(dns.getRrFromNameServerDbAt(i))));}return JSON.stringify(r);})()",
     "var L=JSON.parse(V);for(var i=dns.getSizeOfNameServerDb()-1;i>=0;i--){var x=JSON.parse(JSON.stringify(dns.getRrFromNameServerDbAt(i)));"
     "if(x.pduType==='DnsRrA'){dns.removeARecordFromNameServerDb(x.name,x.ipAddress);}else if(x.pduType==='DnsRrCname'){dns.removeCNAMEFromNameServerDb(x.name,x.canonicalName||x.cname||x.hostName||'');}}"
     "for(var j=0;j<L.length;j++){if(L[j].pduType==='DnsRrCname'){dns.addCNAMEToNameServerDb(L[j].name,L[j].canonicalName||L[j].cname||L[j].hostName);}else{dns.addARecordToNameServerDb(L[j].name,L[j].ipAddress);}}",
     json.dumps([{"name": "lab.test", "ipAddress": "192.168.1.10", "pduType": "DnsRrA"},
                 {"name": "www.lab.test", "cname": "lab.test", "canonicalName": "lab.test", "hostName": "lab.test", "pduType": "DnsRrCname"}])),
    ("SRV HTTP service", "http.isEnabled()", "http.setEnable(V);", False),
    ("SRV HTTPS service", "https.isHttpsEnabled()", "https.setHttpsEnable(V);", False),
    ("SRV HTTP page", "String(http.getPage('helloworld.html'))", "http.setPageContents('helloworld.html',V);", "<html>changed</html>"),
    ("SRV FTP service", "ftp.isEnabled()", "ftp.setEnabled(V);", False),
    ("SRV FTP users", "(function(){var r=[];for(var i=0;i<fm.getUsersCount();i++){r.push([String(fm.getUsernameAt(i)),String(fm.getPasswordAt(i)),String(fm.getPermissionAt(i))]);}return JSON.stringify(r);})()",
     "var L=JSON.parse(V);var cur=[];for(var i=0;i<fm.getUsersCount();i++){cur.push(String(fm.getUsernameAt(i)));}for(var k=0;k<cur.length;k++){fm.removeFtpUser(cur[k]);}for(var j=0;j<L.length;j++){fm.addFtpUser(L[j][0],L[j][1],L[j][2]);}",
     json.dumps([["cisco", "cisco", "RWDNL"], ["student", "s3cret", "RL"]])),
    ("SRV SMTP service", "smtp.isEnabled()", "smtp.setEnable(V);", False),
    ("SRV POP3 service", "pop.isEnabled()", "pop.setEnable(V);", False),
    ("SRV email domain", "String(smtp.getServerDomainName())", "smtp.setServerDomainName(V);", "lab.test"),
    ("SRV NTP service", "ntp.isEnabled()", "ntp.setEnabled(V);", False),
    ("SRV NTP auth", "ntp.getNtpServerAuthentication()", "ntp.setNtpServerAuthentication(V);", True),
    ("SRV NTP key", "ntp.getKeyId()", "ntp.setKeyID(V);", 7),
    ("SRV NTP md5", "String(ntp.getServerMd5Str())", "ntp.setServerMd5Str(V);", "labkey"),
    ("SRV Syslog service", "sl.isEnabled()", "sl.setEnable(V);", False),
    ("SRV TFTP service", "tf.isEnabled()", "tf.setEnabled(V);", False),
    ("SRV RADIUS port", "rad.getPort()", "rad.setPort(V);", 1812),
]


def main() -> None:
    import sys
    only = sys.argv[1:]
    cases = [c for c in CASES if not only or any(o.lower() in c[0].lower() for o in only)]
    send = pt_bridge.connect()
    rows = []
    try:
        for name, read, write, test in cases:
            js = (PRE + "var o={};function R(){return %s;}" % read
                  + "function W(V){%s}" % write
                  + "try{o.orig=R();}catch(e){o.err='read: '+e;}"
                  + "if(!o.err){try{W(%s);o.test=R();}catch(e){o.err='write: '+e;}"
                  % json.dumps(test)
                  + "try{W(o.orig);o.back=R();}catch(e){o.err=(o.err||'')+' restore: '+e;}}"
                  + "reportResult(JSON.stringify(o));")
            raw = send(js, 60)
            o = json.loads(raw) if raw else {"err": "no answer"}
            if o.get("err"):
                verdict = "ERROR " + o["err"][:90]
            else:
                took = str(o.get("test")) == str(test) if not isinstance(test, str) or not test.startswith("[") \
                    else json.loads(o["test"]) != json.loads(o["orig"])
                exact = o.get("back") == o.get("orig")
                verdict = ("PASS" if took and exact else
                           f"set {'ok' if took else 'IGNORED'}, restore {'exact' if exact else 'DIFFERS'}")
            rows.append((name, verdict, o.get("orig"), o.get("test"), o.get("back")))
            print(f"{name:24} {verdict}")
    finally:
        try:
            PTLab(send).open_file(str(ROOT / "labs" / "test-lab.pkt"))
        finally:
            send.close()
    Path("/private/tmp/claude-502/spk/s9.json").write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
