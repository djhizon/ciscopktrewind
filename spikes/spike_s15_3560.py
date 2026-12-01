"""Spike S15: what a real 3560 (and 2911/2960) does with the multilayer planner's assumptions.

Answers the package H review: after `switchport` on a routed port, are duplex/speed still printed?
Does `mac-address` work on an SVI, and `no mac-address`? Are the bare `no switchport trunk native
vlan` / `no mac-address` forms accepted? How are port-channel members printed, and can a member's
L2 mode be changed alone? Does PT print vtp lines? Saves every interesting config under
corpus/pt-9.0.0/s15-*.txt. Adds a throwaway 3560 (MLS1); reopens labs/test-lab.pkt at the end.
Usage: python spikes/spike_s15_3560.py
"""

import json
import time
from pathlib import Path

from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "corpus" / "pt-9.0.0"


def main() -> None:
    s = pt_bridge.connect()
    js = lambda body, t=60: json.loads(s("var net=ipc.network(),o={};function t(f){try{return f();}catch(e){return 'ERR '+e;}}"
                                         + body + "reportResult(JSON.stringify(o));", t))

    def cmd(dev, mode, line):
        r = js("o.r=t(function(){var x=net.getDevice(%s).enterCommand(%s,%s);return [x.first,String(x.second).slice(0,200)];});"
               % (json.dumps(dev), json.dumps(line), json.dumps(mode)))["r"]
        return r

    def run(dev):
        return js("o.r=t(function(){return String(net.getDevice(%s).enterCommand('show running-config','enable').second);});"
                  % json.dumps(dev))["r"]

    def block(text, header):
        lines, out, on = text.splitlines(), [], False
        for ln in lines:
            if ln == header:
                on = True
            elif on and not ln.startswith(" "):
                break
            if on:
                out.append(ln)
        return "\n".join(out)

    def seq(dev, steps):
        return [(line, cmd(dev, mode, line)[0]) for mode, line in steps]

    try:
        js("var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();var n=lw.addDevice(16,'3560-24PS',500,450);"
           "var d=net.getDevice(n);d.setName('MLS1');d.skipBoot();")
        for _ in range(60):
            if len(run("MLS1") or "") > 100:
                break
            time.sleep(1)
        print("1 routed -> switchport (Fa0/2):")
        print("  ", seq("MLS1", [("global", "interface FastEthernet0/2"), ("", "no switchport"),
                                  ("", "ip address 10.20.20.1 255.255.255.252")]))
        print("   routed block:", repr(block(run("MLS1"), "interface FastEthernet0/2")))
        print("  ", seq("MLS1", [("global", "interface FastEthernet0/2"), ("", "no ip address"), ("", "switchport")]))
        r = run("MLS1")
        print("   after switchport:", repr(block(r, "interface FastEthernet0/2")))
        (OUT / "s15-mls-routed-back.running-config.txt").write_text(r)

        print("2 SVI mac-address:")
        print("  ", seq("MLS1", [("global", "ip routing"), ("global", "vlan 10"), ("global", "interface Vlan10"),
                                  ("", "ip address 10.10.10.1 255.255.255.0")]))
        print("   svi:", repr(block(run("MLS1"), "interface Vlan10")))
        print("  ", seq("MLS1", [("global", "interface Vlan10"), ("", "mac-address 0011.2233.4455")]))
        print("   svi typed mac:", repr(block(run("MLS1"), "interface Vlan10")))
        print("  ", seq("MLS1", [("global", "interface Vlan10"), ("", "no mac-address")]))
        print("   svi no mac:", repr(block(run("MLS1"), "interface Vlan10")))
        print("  ", seq("MLS1", [("global", "no interface Vlan10"), ("global", "interface Vlan10")]))
        print("   svi recreated:", repr(block(run("MLS1"), "interface Vlan10")))

        print("3 bare no-forms:")
        print("  ", seq("MLS1", [("global", "interface FastEthernet0/3"), ("", "switchport trunk encapsulation dot1q"),
                                  ("", "switchport mode trunk"), ("", "switchport trunk native vlan 10")]))
        print("   trunk:", repr(block(run("MLS1"), "interface FastEthernet0/3")))
        print("  ", seq("MLS1", [("global", "interface FastEthernet0/3"), ("", "no switchport trunk native vlan")]))
        print("   bare native removed:", repr(block(run("MLS1"), "interface FastEthernet0/3")))
        print("  ", seq("MLS1", [("global", "interface FastEthernet0/3"), ("", "no switchport mode"),
                                  ("", "no switchport trunk encapsulation")]))
        print("   back to default:", repr(block(run("MLS1"), "interface FastEthernet0/3")))
        sw = seq("SW1", [("global", "interface FastEthernet0/10"), ("", "switchport mode trunk"),
                         ("", "switchport trunk native vlan 10"), ("", "no switchport trunk native vlan"),
                         ("", "no switchport mode")])
        print("   2960 bare native:", sw, repr(block(run("SW1"), "interface FastEthernet0/10")))
        rt = seq("R1", [("global", "interface GigabitEthernet0/2"), ("", "mac-address 0011.2233.4456")])
        r1a = block(run("R1"), "interface GigabitEthernet0/2")
        rt2 = seq("R1", [("global", "interface GigabitEthernet0/2"), ("", "no mac-address")])
        print("   2911 mac:", rt, repr(r1a), rt2, repr(block(run("R1"), "interface GigabitEthernet0/2")))

        print("4 port-channel members:")
        print("  ", seq("MLS1", [("global", "interface FastEthernet0/4"), ("", "channel-group 1 mode active"),
                                  ("global", "interface FastEthernet0/5"), ("", "channel-group 1 mode active"),
                                  ("global", "interface Port-channel1"), ("", "switchport trunk encapsulation dot1q"),
                                  ("", "switchport mode trunk")]))
        r = run("MLS1")
        print("   Po1:", repr(block(r, "interface Port-channel1")))
        print("   Fa0/4:", repr(block(r, "interface FastEthernet0/4")))
        print("   member alone ->", seq("MLS1", [("global", "interface FastEthernet0/4"), ("", "switchport mode access")]),
              repr(block(run("MLS1"), "interface FastEthernet0/4")))
        (OUT / "s15-mls-portchannel.running-config.txt").write_text(run("MLS1"))

        print("5 vtp:", seq("MLS1", [("global", "vtp mode transparent"), ("global", "vtp domain LAB")]),
              "vtp lines printed:", [ln for ln in run("MLS1").splitlines() if ln.startswith("vtp") or ln.startswith("vlan ")])
    finally:
        try:
            PTLab(s).open_file(str(ROOT / "labs" / "test-lab.pkt"))
        finally:
            s.close()


if __name__ == "__main__":
    main()
