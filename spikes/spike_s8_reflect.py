"""Spike S8/S9: which getters do PC, server and service objects really have?

Lists method names on PT objects by reflection (for-in / Object.getOwnPropertyNames
on the object and its prototype), read-only. Usage: python spikes/spike_s8_reflect.py
"""

import json
import sys

from ciscopktrewind.transports import pt_bridge

JS = r"""
function names(o){ var s={}; try{ for(var k in o){ s[k]=1; } }catch(e){}
  try{ var p=o; for(var i=0;i<4&&p;i++){ Object.getOwnPropertyNames(p).forEach(function(k){s[k]=1;}); p=Object.getPrototypeOf(p);} }catch(e){}
  return Object.keys(s).filter(function(k){return /^(get|is|set|add|remove|has|can|enable|count)/i.test(k);}).sort(); }
var out={}, net=ipc.network();
function grab(label, f){ try{ var o=f(); out[label]= o ? names(o) : null; }catch(e){ out[label]='ERR '+e; } }
var pc=net.getDevice('PC1'), sv=net.getDevice('SRV1');
grab('pc', function(){return pc;});
grab('pc.port', function(){return pc.getPort('FastEthernet0');});
grab('pc.HostIpProcess', function(){return pc.getProcess('HostIpProcess');});
grab('pc.DnsClientProcess', function(){return pc.getProcess('DnsClientProcess');});
grab('pc.DnsClient', function(){return pc.getProcess('DnsClient');});
PROCS.forEach(function(n){ grab('srv.'+n, function(){return sv.getProcess(n);}); });
reportResult(JSON.stringify(out));
"""
PROCS = ["DnsServerProcess", "DnsServer", "HttpServer", "HttpsServer", "FtpServer", "EmailServer", "SmtpServer",
         "Pop3Server", "NtpServerProcess", "NtpServer", "AaaServerProcess", "AAAServerProcess", "RadiusServerProcess",
         "TacacsServerProcess", "SyslogServer", "TftpServer", "DhcpServerMain", "HostIpProcess", "FirewallProcess",
         "Ipv6Process", "DnsClientProcess"]


def main() -> None:
    send = pt_bridge.connect()
    try:
        raw = send(JS.replace("PROCS", json.dumps(PROCS)), 60)
    finally:
        send.close()
    out = json.loads(raw)
    json.dump(out, sys.stdout, indent=0)


if __name__ == "__main__":
    main()
