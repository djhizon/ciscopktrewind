"""Spike S10: read the whole lab in one round trip, and how it scales.

One JS call returns every device (name, model, type, serial; IOS running-config and
VLAN table for routers/switches; IP settings for hosts) and every cable. Measures time
and reply size on the lab as it is, then with 15 temporary PCs added (removed after).
Usage: python spikes/spike_lab_read.py
"""

import json
import statistics
import time

from ciscopktrewind.transports import pt_bridge

READ_LAB = r"""
var net=ipc.network(), out={devices:[],links:[]};
function v(o,m){try{return (o&&typeof o[m]==='function')?o[m]():null;}catch(e){return null;}}
for(var i=0;i<net.getDeviceCount();i++){
  var d=net.getDeviceAt(i), e={name:String(d.getName()),model:String(d.getModel()),type:v(d,'getType'),
    serial:String(v(d,'getSerialNumber'))};
  if(e.name.indexOf('Power Distribution')===0){continue;}
  var cl=null; try{cl=d.getCommandLine();}catch(x){}
  if(cl && typeof d.enterCommand==='function' && (e.type===0||e.type===1||e.type===16)){
    e.run=String(d.enterCommand('show running-config','enable').second);
    var vm=null;try{vm=d.getProcess('VlanManager');}catch(x){}
    if(vm){e.vlans=[];for(var k=0;k<vm.getVlanCount();k++){var x=vm.getVlanAt(k);e.vlans.push([x.getVlanNumber(),String(x.getName())]);}}
  } else {
    var hp=null;try{hp=d.getProcess('HostIpProcess');}catch(x){}
    e.gateway=String(v(hp,'getDefaultGateway')); e.ports=[];
    var names=[];try{names=d.getPorts();}catch(x){}
    for(var k=0;k<names.length;k++){var p=d.getPort(String(names[k]));if(!p){continue;}
      e.ports.push([String(names[k]),String(v(p,'getIpAddress')),String(v(p,'getSubnetMask')),v(p,'isDhcpClientOn')]);}
  }
  out.devices.push(e);
}
for(var k=0;k<net.getLinkCount();k++){var l=net.getLinkAt(k);try{
  out.links.push([String(l.getPort1().getOwnerDevice().getName()),String(l.getPort1().getName()),
                  String(l.getPort2().getOwnerDevice().getName()),String(l.getPort2().getName()),String(l.getConnectionType())]);}catch(x){}}
reportResult(JSON.stringify(out));
"""


def measure(send, label: str, n: int = 20) -> None:
    times, size, lab = [], 0, None
    for _ in range(n):
        t0 = time.time()
        raw = send(READ_LAB, 30)
        times.append((time.time() - t0) * 1000)
        size, lab = len(raw), json.loads(raw)
    times.sort()
    print(f"{label}: {len(lab['devices'])} devices, {len(lab['links'])} links, reply {size / 1024:.1f} KB, "
          f"median {statistics.median(times):.0f} ms, p95 {times[int(0.95 * (n - 1))]:.0f} ms")
    print("   types:", sorted({(d['model'], d['type']) for d in lab['devices']}))


def main() -> None:
    send = pt_bridge.connect()
    try:
        measure(send, "lab as is")
        added = send("var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();var a=[];"
                     "for(var i=0;i<15;i++){var n=lw.addDevice(8,'PC-PT',100+i*40,600);ipc.network().getDevice(n).setName('TMP'+i);a.push('TMP'+i);}"
                     "reportResult(JSON.stringify(a));", 30)
        print("added:", added)
        measure(send, "with 15 extra PCs")
    finally:
        try:
            send("var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();"
                 "for(var i=0;i<15;i++){try{lw.removeDevice('TMP'+i);}catch(e){}}"
                 "reportResult(String(ipc.network().getDeviceCount()));", 30)
        finally:
            send.close()


if __name__ == "__main__":
    main()
