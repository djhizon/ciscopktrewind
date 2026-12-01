"""Spike S14: canvas operations and their read-backs on real PT.

Adds a throwaway PC (PC9) and a 3560 (MLS1), then measures:
  - createLink per cable type, and deleteLink, read back via the port's link;
  - removeDevice (cables go with it);
  - HTTP page create/delete on SRV1's http: file system;
  - serial uniqueness of duplicateDevice and the serials of every device type;
  - canvas notes add/read/change/remove; network description get/set;
  - isActivityFile / isSimulationMode / isRealtimeMode;
  - a real 3560 running-config before/after SVI, routed port and ip routing
    (saved to corpus/pt-9.0.0/mls1-3560.*.txt for package H).
Every call is wrapped in try/catch. Reopens labs/test-lab.pkt at the end.
Usage: python spikes/spike_s14_canvas.py
"""

import json
from pathlib import Path

from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[1]
HEAD = ("var aw=ipc.appWindow(),lw=aw.getActiveWorkspace().getLogicalWorkspace(),net=ipc.network(),o={};"
        "function t(f){try{var v=f();return (v===undefined)?'undefined':(typeof v==='object'&&v!==null?JSON.parse(JSON.stringify(v)):v);}catch(e){return 'ERR '+e;}}"
        "function linkOf(dn,pn){try{var p=net.getDevice(dn).getPort(pn);var l=p.getLink();if(!l){return null;}"
        "var a=l.getPort1(),b=l.getPort2();return [String(a.getOwnerDevice().getName()),String(a.getName()),"
        "String(b.getOwnerDevice().getName()),String(b.getName()),String(l.getConnectionType())];}catch(e){return 'ERR '+e;}}")


def main() -> None:
    s = pt_bridge.connect()
    js = lambda body, t=60: json.loads(s(HEAD + body + "reportResult(JSON.stringify(o));", t))
    try:
        print("modes:", js("o.activity=t(function(){return aw.getActiveFile().isActivityFile();});"
                           "o.sim=t(function(){return aw.isSimulationMode();});o.rt=t(function(){return aw.isRealtimeMode();});"))
        print("serials:", js("o.s={};for(var i=0;i<net.getDeviceCount();i++){var d=net.getDeviceAt(i);"
                             "o.s[String(d.getName())]=[d.getType(),String(d.getModel()),t(function(){return String(d.getSerialNumber());})];}"))
        print("add:", js("o.pc=t(function(){var n=lw.addDevice(8,'PC-PT',650,450);net.getDevice(n).setName('PC9');return String(net.getDevice('PC9').getName());});"
                         "o.mls=t(function(){var n=lw.addDevice(16,'3560-24PS',500,450);net.getDevice(n).setName('MLS1');return n;});"
                         "o.serials=[t(function(){return String(net.getDevice('PC9').getSerialNumber());}),"
                         "t(function(){return String(net.getDevice('MLS1').getSerialNumber());})];"))
        for cable, a, b in [(8100, ("PC9", "FastEthernet0"), ("SW1", "FastEthernet0/5")),
                            (8101, ("MLS1", "FastEthernet0/1"), ("SW1", "FastEthernet0/6")),
                            (8108, ("PC9", "RS 232"), ("R1", "Console"))]:
            v = {"a1": json.dumps(a[0]), "a2": json.dumps(a[1]), "b1": json.dumps(b[0]), "b2": json.dumps(b[1]), "c": cable}
            r = js(("o.create=t(function(){return lw.createLink(%(a1)s,%(a2)s,%(b1)s,%(b2)s,%(c)d);});o.link=linkOf(%(a1)s,%(a2)s);"
                    "o.del=t(function(){return lw.deleteLink(%(a1)s,%(a2)s);});o.after=linkOf(%(a1)s,%(a2)s);"
                    "o.recreate=t(function(){return lw.createLink(%(a1)s,%(a2)s,%(b1)s,%(b2)s,%(c)d);});o.link2=linkOf(%(a1)s,%(a2)s);") % v)
            print(f"cable {cable}:", r)
        print("port.deleteLink:", js("o.d=t(function(){return net.getDevice('PC9').getPort('FastEthernet0').deleteLink();});"
                                     "o.after=linkOf('PC9','FastEthernet0');"))
        print("page:", js("var fs=net.getDevice('SRV1').getProcess('FileManager').getFileSystem('http:'),"
                          "hs=net.getDevice('SRV1').getProcess('HttpServer');"
                          "o.set=t(function(){return hs.setPageContents('new.html','<html>hi</html>');});"
                          "o.count=t(function(){return fs.getFileCount();});o.get=t(function(){return String(hs.getPage('new.html'));});"
                          "o.rm=t(function(){return fs.removeFile('new.html');});o.count2=t(function(){return fs.getFileCount();});"
                          "o.get2=t(function(){return String(hs.getPage('new.html'));});"))
        print("notes:", js("o.ids0=t(function(){return lw.getCanvasNoteIds();});"
                           "o.add=t(function(){return lw.addNote(100,100,0,'probe note');});"
                           "o.ids=t(function(){return lw.getCanvasNoteIds();});"
                           "var id=null;try{var L=lw.getCanvasNoteIds();id=L[L.length-1];}catch(e){}"
                           "o.text=t(function(){return String(lw.getCanvasNoteText(id));});"
                           "o.chg=t(function(){return lw.changeNoteText(id,'changed');});o.text2=t(function(){return String(lw.getCanvasNoteText(id));});"
                           "o.pos=t(function(){return [lw.getCanvasItemX(id),lw.getCanvasItemY(id)];});"
                           "o.rm=t(function(){return lw.removeCanvasItem(id);});o.ids2=t(function(){return lw.getCanvasNoteIds();});"
                           "o.desc=t(function(){return String(aw.getActiveFile().getNetworkDescription());});"
                           "o.desc_set=t(function(){aw.getActiveFile().setNetworkDescription('probe');return String(aw.getActiveFile().getNetworkDescription());});"))
        print("duplicate:", js("o.dup=t(function(){return aw.getActiveFile().duplicateDevice(net.getDevice('PC9'));});"
                               "o.after=t(function(){var r=[];for(var i=0;i<net.getDeviceCount();i++){var d=net.getDeviceAt(i);"
                               "if(String(d.getModel())==='PC-PT'){r.push([String(d.getName()),String(d.getSerialNumber())]);}}return r;});"))
        # Real 3560 captures for package H
        cfg = lambda: js("var d=net.getDevice('MLS1');o.run=t(function(){return String(d.enterCommand('show running-config','enable').second);});")["run"]
        base = cfg()
        for line_mode in [("global", "ip routing"), ("global", "vlan 10"), ("global", "interface Vlan10"),
                          ("", "ip address 10.10.10.1 255.255.255.0"), ("", "no shutdown"),
                          ("global", "interface FastEthernet0/2"), ("", "no switchport"),
                          ("", "ip address 10.20.20.1 255.255.255.252"),
                          ("global", "interface FastEthernet0/3"), ("", "switchport trunk encapsulation dot1q"),
                          ("", "switchport mode trunk"), ("global", "spanning-tree vlan 10 priority 4096")]:
            r = js("var d=net.getDevice('MLS1');o.r=t(function(){var x=d.enterCommand(%s,%s);return [x.first,String(x.second).slice(0,120)];});"
                   % (json.dumps(line_mode[1]), json.dumps(line_mode[0])))
            print("  3560", line_mode, r["r"])
        after = cfg()
        out = ROOT / "corpus" / "pt-9.0.0"
        (out / "mls1-3560.base.running-config.txt").write_text(base)
        (out / "mls1-3560.l3.running-config.txt").write_text(after)
        print("3560 captured:", len(base), "->", len(after), "chars")
        print("remove:", js("o.rm=t(function(){return lw.removeDevice('PC9');});o.gone=t(function(){return net.getDevice('PC9')==null;});"
                            "o.sw5=linkOf('SW1','FastEthernet0/5');o.rm2=t(function(){return lw.removeDevice('MLS1');});"
                            "o.sw6=linkOf('SW1','FastEthernet0/6');"))
    finally:
        try:
            PTLab(s).open_file(str(ROOT / "labs" / "test-lab.pkt"))
        finally:
            s.close()


if __name__ == "__main__":
    main()
