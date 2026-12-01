"""Spike 5: can ciscopktrewind snapshot and restore things changed in PT's GUI tabs?

On a PC and a server (added to the lab and cabled to SW1 if missing):
  - read host state: per-port IP/mask/DHCP/IPv6/MAC, default gateway, DNS;
  - make GUI-style changes through the same settings the Desktop/Config tabs write:
    wrong IP, wrong gateway, DHCP switched on, cable unplugged, server DHCP pool edited;
  - write the old values back and check the state reads back identical;
  - read the topology (devices, links, cable types).
Calls come from Mats2208's measured API notes (skill/reference/script-engine-api.md,
host_js.py, service_js.py, topology_js.py). Usage: python spikes/spike_gui_state.py
"""

import json

from ciscopktrewind.transports import pt_bridge

HOST_STATE = r"""
function __host(name){
  var d=ipc.network().getDevice(name); if(!d){return null;}
  function v(o,m){try{return (o&&typeof o[m]==='function')?o[m]():null;}catch(e){return 'ERR';}}
  var ports=[], names=[];
  try{ names=d.getPorts(); }catch(e){}
  for(var i=0;i<names.length;i++){
    var p=d.getPort(String(names[i])); if(!p){continue;}
    ports.push({name:String(names[i]), ip:String(v(p,'getIpAddress')), mask:String(v(p,'getSubnetMask')),
      dhcp:v(p,'isDhcpClientOn'), mac:String(v(p,'getMacAddress')), ipv6:v(p,'isIpv6Enabled'),
      dns:String(v(p,'getDnsServerIp')), linked:(function(){try{return p.getLink()!=null;}catch(e){return null;}})()});
  }
  var hp=null; try{hp=d.getProcess('HostIpProcess');}catch(e){}
  return {model:String(d.getModel()), gateway:String(v(hp,'getDefaultGateway')), ports:ports};
}
"""


def main() -> None:
    send = pt_bridge.connect()

    def js(body: str, t: float = 30):
        raw = send("var net=ipc.network();var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();"
                   + HOST_STATE + "var o={};" + body + "reportResult(JSON.stringify(o));", t)
        if raw is None or raw.startswith("PT_ERROR"):
            raise RuntimeError(raw)
        return json.loads(raw)

    try:
        made = js("""
        function ensure(name,type,model,x,y){var d=net.getDevice(name);if(d){return 'existed';}
          var n=lw.addDevice(type,model,x,y);net.getDevice(n).setName(name);return 'added';}
        o.pc=ensure('PC1',8,'PC-PT',450,380); o.srv=ensure('SRV1',9,'Server-PT',600,380);
        function cable(a,pa,b,pb){var p=net.getDevice(a).getPort(pa);if(p&&p.getLink()!=null){return 'existed';}
          return String(lw.createLink(a,pa,b,pb,8100));}
        o.c1=cable('PC1','FastEthernet0','SW1','FastEthernet0/3');
        o.c2=cable('SRV1','FastEthernet0','SW1','FastEthernet0/4');
        var p=net.getDevice('PC1').getPort('FastEthernet0'); p.setDhcpClientFlag(false);
        p.setIpSubnetMask('192.168.1.50','255.255.255.0'); p.setDefaultGateway('192.168.1.1'); p.setDnsServerIp('192.168.1.10');
        var s=net.getDevice('SRV1').getPort('FastEthernet0'); s.setDhcpClientFlag(false); s.setIpSubnetMask('192.168.1.10','255.255.255.0');
        """)
        print("setup:", made)

        base = js("o.pc=__host('PC1');")["pc"]
        print("\nPC1 state as read:", {k: base[k] for k in ("model", "gateway")},
              [p for p in base["ports"] if p["name"] == "FastEthernet0"])

        def change_and_restore(label: str, change: str, restore: str) -> None:
            before = js("o.s=__host('PC1');")["s"]
            js(change)
            after = js("o.s=__host('PC1');")["s"]
            js(restore)
            back = js("o.s=__host('PC1');")["s"]
            seen = after != before
            print(f"  {label:<24} change visible: {seen!s:<5}  restored identical: {back == before}")
            if back != before:
                print("     before:", [p for p in before['ports'] if p['name'] == 'FastEthernet0'], before["gateway"])
                print("     back:  ", [p for p in back['ports'] if p['name'] == 'FastEthernet0'], back["gateway"])

        P = "var p=net.getDevice('PC1').getPort('FastEthernet0');"
        print("\nGUI-style mistakes on PC1, then writing the old values back:")
        change_and_restore("wrong IP", P + "p.setIpSubnetMask('10.9.9.9','255.0.0.0');",
                           P + "p.setIpSubnetMask('192.168.1.50','255.255.255.0');")
        change_and_restore("wrong gateway", P + "p.setDefaultGateway('192.168.1.254');",
                           P + "p.setDefaultGateway('192.168.1.1');")
        change_and_restore("switched to DHCP", P + "p.setDhcpClientFlag(true);",
                           P + "p.setDhcpClientFlag(false);p.setIpSubnetMask('192.168.1.50','255.255.255.0');"
                               "p.setDefaultGateway('192.168.1.1');p.setDnsServerIp('192.168.1.10');")
        change_and_restore("cable unplugged", P + "p.deleteLink();",
                           "lw.createLink('PC1','FastEthernet0','SW1','FastEthernet0/3',8100);")

        srv = js("""
        var dm=null;try{dm=net.getDevice('SRV1').getProcess('DhcpServerMain');}catch(e){}
        var dp=null;try{dp=dm.getDhcpServerProcessByPortName('FastEthernet0');}catch(e){}
        o.has_main=!!dm; o.has_port=!!dp; o.pools=[];
        if(dp){for(var i=0;i<dp.getPoolCount();i++){var q=dp.getPoolAt(i);
          o.pools.push({name:String(q.getDhcpPoolName()),gw:String(q.getDefaultRouter()),start:String(q.getStartIp())});}}
        if(dp&&dp.getPoolCount()>0){var q=dp.getPoolAt(0);var old=String(q.getDefaultRouter());
          q.setDefaultRouter('10.0.0.254');o.changed=String(q.getDefaultRouter());q.setDefaultRouter(old);o.back=String(q.getDefaultRouter());}
        """)
        print("\nSRV1 DHCP service:", srv)

        topo = js("""
        o.devices=[];for(var i=0;i<net.getDeviceCount();i++){var d=net.getDeviceAt(i);
          var x=null,y=null;try{x=d.getXCoordinate();y=d.getYCoordinate();}catch(e){}
          o.devices.push([String(d.getName()),String(d.getModel()),x,y]);}
        o.links=[];for(var k=0;k<net.getLinkCount();k++){var l=net.getLinkAt(k);try{
          o.links.push([String(l.getPort1().getOwnerDevice().getName())+':'+String(l.getPort1().getName()),
                        String(l.getPort2().getOwnerDevice().getName())+':'+String(l.getPort2().getName()),String(l.getConnectionType())]);}catch(e){}}
        """)
        print("\nTopology:", topo["devices"])
        print("Links:", topo["links"])
    finally:
        send.close()


if __name__ == "__main__":
    main()
