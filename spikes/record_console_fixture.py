"""Record real successive console reads from R1 as an offline test fixture.

Types a realistic session into R1's console (the CLI tab's line) and saves the full
getOutput() after every step, plus the commands that were typed, to
tests/fixtures/console/r1-session.json. Includes a typo, an `enable secret`, paged
output, and enough output to make Packet Tracer trim its buffer. Leaves R1 as found.
Usage: python spikes/record_console_fixture.py
"""

import json
from pathlib import Path

from ciscopktrewind.transports import pt_bridge

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "console" / "r1-session.json"
# Not recorded: wake the console (Return), break a stuck DNS lookup (Ctrl+Shift+6) and
# leave any config mode, so the session starts at R1> like a student's would.
PREAMBLE = ("var cl=ipc.network().getDevice('R1').getCommandLine();cl.enterChar(30,0);cl.enterCommand('');"
            "if(String(cl.getPrompt()).indexOf('(config')>=0){cl.enterCommand('end');}"
            "if(/#\\s*$/.test(String(cl.getPrompt()))){cl.enterCommand('disable');}"
            "reportResult(JSON.stringify(String(cl.getPrompt())));")
STEPS = [
    ["enable"], ["configure terminal"], ["interface GigabitEthernet0/2"], ["descriptoin typo here"],
    ["description uplink"], ["exit"], ["enable secret fixtureSecret1"], ["end"],
    ["show ip interface brief"],
] + [["show version", " ", "q"] for _ in range(12)] + [
    ["configure terminal"], ["interface GigabitEthernet0/2"], ["no description"], ["exit"],
    ["no enable secret"], ["end"],
]


def main() -> None:
    send = pt_bridge.connect()
    reads, hostname = [], None
    try:
        def step(keys):
            js = ("var d=ipc.network().getDevice('R1');var cl=d.getCommandLine();var k=%s;"
                  "for(var i=0;i<k.length;i++){if(k[i]===' '||k[i]==='q'){cl.enterChar(k[i].charCodeAt(0),0);}"
                  "else{cl.enterCommand(k[i]);}}"
                  "reportResult(JSON.stringify({out:String(cl.getOutput()),prompt:String(cl.getPrompt()),"
                  "host:String(d.getHostName())}));" % json.dumps(keys))
            return json.loads(send(js, 60))
        print("prompt before recording:", send(PREAMBLE, 90))
        first = step([])
        hostname = first["host"]
        reads.append(first["out"])
        for keys in STEPS:
            reads.append(step(keys)["out"])
    finally:
        send.close()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"device": "R1", "hostname": hostname, "typed": STEPS, "reads": reads,
                               "source": "PT 9.0.0, R1 console via getCommandLine().getOutput(), 2026-12-01"},
                              indent=1) + "\n")
    lens = [len(r) for r in reads]
    print(f"saved {len(reads)} reads to {OUT}; buffer lengths {min(lens)}..{max(lens)}, "
          f"trimmed {sum(1 for a, b in zip(lens, lens[1:]) if b < a)} time(s)")


if __name__ == "__main__":
    main()
