"""Proof run for 0.2: the CLI session log, attribution, startup-config and reload events.

A scripted student types about 150 commands into R1's and SW1's CLI tabs (the console
line, exactly as a person would) while `ciscopktrewind start` watches: typos, an
`enable secret`, paged output, enough `show version` to make Packet Tracer trim its
buffer several times, `write memory`, `erase startup-config` and a `reload` with
unsaved changes. Passes only if:
  - every typed command is in the log once, in order, outside flagged gaps;
  - every config change the student made is attributed to typed commands;
  - the secret never reaches the store (any file);
  - the startup overwrite, the erase and the reload are all reported;
  - R1 is never reported as removed while it reboots.
Throwaway store; leaves the lab as found (reopens labs/test-lab.pkt).
Needs Packet Tracer with labs/test-lab.pkt open and the MCP Control Center connected.
Usage: python proof/run_v02.py   ->  proof/results/<date>-v0.2.md
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTLab

ROOT = Path(__file__).resolve().parents[1]
BIN = str(Path(sys.executable).with_name("ciscopktrewind"))
STORE = Path(tempfile.mkdtemp()) / "store"
ENV = {**os.environ, "CISCOPKTREWIND_HOME": str(STORE)}
SECRET = "proofSecret9"
LOG: list[str] = []
CHECKS: list[tuple[str, bool]] = []

PAUSE = 0.4                                   # between commands, like a quick typist
PAGED = {"show running-config", "show version", "show interfaces status", "show vlan brief",
         "show mac address-table", "show interfaces description"}


def say(text: str) -> None:
    print(text, flush=True)
    LOG.append(text)


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    say(f"CHECK {'PASS' if ok else 'FAIL'}: {name}" + (f"\n      {detail}" if detail and not ok else ""))


class Student:
    """Types into a device's CLI tab; remembers every command it typed at a prompt."""

    def __init__(self, send, device: str):
        self.send, self.device, self.typed = send, device, []

    def _js(self, body: str, retry: bool = True):
        """Reads may be retried. Typing never is: PT can run a call late after a stall
        (measured: ~60 s), so a re-sent command would really be typed twice."""
        js = "var cl=ipc.network().getDevice(%s).getCommandLine();%s" % (json.dumps(self.device), body)
        for _ in range(3 if retry else 1):
            raw = self.send(js, 60 if retry else 180)
            if raw is not None:
                return json.loads(raw)
            time.sleep(2)
        raise RuntimeError(f"Packet Tracer did not answer for {self.device}")

    def tail(self) -> str:
        return self._js("reportResult(JSON.stringify(String(cl.getOutput()).slice(-300)));")

    def prompt(self) -> str:
        return self._js("reportResult(JSON.stringify(String(cl.getPrompt())));")

    def type(self, *cmds: str) -> None:
        """Type each command; if the output stops at --More--, page once, then quit with q
        (as a person would; otherwise the next command's first letter goes to the pager)."""
        for c in cmds:
            if self.typed and self.typed[-1] in PAGED and self.tail().endswith("--More-- "):
                self.key("q")                 # a late pause: quit it before typing on
            self._js("cl.enterCommand(%s);reportResult('1');" % json.dumps(c), retry=False)
            if c:
                self.typed.append(c)
            time.sleep(PAUSE)
            if c in PAGED and self.tail().endswith("--More-- "):
                self.key(" ")
                if self.tail().endswith("--More-- "):
                    self.key("q")

    def answer(self, text: str) -> None:
        """Reply to a [confirm] / [yes/no] question (not a command)."""
        self._js("cl.enterCommand(%s);reportResult('1');" % json.dumps(text), retry=False)
        time.sleep(PAUSE)

    def key(self, ch: str) -> None:
        self._js("cl.enterChar(%d,0);reportResult('1');" % ord(ch), retry=False)
        time.sleep(PAUSE)

    def wake(self) -> None:
        """Get to the user prompt (Return at 'Press RETURN', break a DNS lookup)."""
        self._js("cl.enterChar(30,0);cl.enterCommand('');"
                 "if(String(cl.getPrompt()).indexOf('(config')>=0){cl.enterCommand('end');}"
                 "reportResult('1');")
        time.sleep(PAUSE)


def r1_session(s: Student) -> None:
    s.type("enable", "configure terminal", "interface GigabitEthernet0/1", "descriptoin typo here",
           "description proof-link", "exit", f"enable secret {SECRET}",
           "ip route 0.0.0.0 0.0.0.0 10.0.0.9", "end")
    s.type("show ip interface brief", "show running-config")
    s.type("configure terminal", "no enable secret", "end")       # so the reload needs no password
    s.type("write memory")                                          # startup overwritten
    time.sleep(3)
    s.type("erase startup-config"); s.answer("")                    # startup erased
    time.sleep(3)
    s.type("write memory")                                          # saved again
    time.sleep(3)
    s.type("configure terminal", "interface GigabitEthernet0/1", "shutdown", "end")   # unsaved
    for _ in range(10):                                             # trims the buffer
        s.type("show version")
    for c in ("show clock", "show ip route", "show interfaces description", "show users") * 5:
        s.type(c)
    s.type("reload")
    if "yes/no" in s.tail():
        s.answer("no")
    s.answer("")                                                    # Proceed with reload? [confirm]
    for _ in range(90):                                             # wait for it to boot
        time.sleep(1)
        if "Press RETURN" in s.tail() or s.prompt().endswith(">"):
            break
    time.sleep(2)
    s.wake()
    s.type("enable", "configure terminal", "interface GigabitEthernet0/1", "no description", "exit",
           "no ip route 0.0.0.0 0.0.0.0 10.0.0.9", "end", "show ip interface brief")


def sw1_session(s: Student) -> None:
    s.type("enable", "configure terminal", "interface FastEthernet0/3", "description proof-sw",
           "switchprot mode access", "switchport mode access", "exit", "vlan 30", "name PROOF", "exit",
           "end", "show vlan brief")
    for c in ("show mac address-table", "show interfaces status", "show clock") * 8:
        s.type(c)
    s.type("configure terminal", "interface FastEthernet0/3", "no description", "exit", "no vlan 30", "end")


def main() -> int:
    say(f"# ciscopktrewind 0.2 proof run, {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n")
    send = pt_bridge.connect()
    r1, sw1 = Student(send, "R1"), Student(send, "SW1")
    try:
        r1.wake(); sw1.wake()
        for st in (r1, sw1):                  # start at the user prompt, like a fresh student
            if st.prompt().endswith("#"):
                st.answer("disable")
        watch = subprocess.Popen([BIN, "start", "--interval", "1"], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, env=ENV)
        out: list[str] = []
        reader = threading.Thread(target=lambda: out.extend(watch.stdout), daemon=True)
        reader.start()
        time.sleep(6)
        sw = threading.Thread(target=sw1_session, args=(sw1,))
        sw.start()
        r1_session(r1)
        sw.join()
        time.sleep(8)                         # let the watcher catch up
        watch.terminate()
        watch.wait(timeout=30)
        reader.join(5)
    finally:
        send.close()
    text = "".join(out)
    say("$ ciscopktrewind start\n" + text)

    # --- what the store holds -----------------------------------------------------------
    store = SnapshotStore(STORE)
    lab_id = next(p.name for p in (STORE / "labs").iterdir())
    log, damaged = store.console_log(lab_id)
    timeline = store.timeline(lab_id)
    total = len(r1.typed) + len(sw1.typed)
    say(f"Typed {total} commands (R1 {len(r1.typed)}, SW1 {len(sw1.typed)}); log has {len(log)} entries, "
        f"{damaged} damaged; timeline {len(timeline)} entries.")

    for st in (r1, sw1):
        got = [e for e in log if e["device"] == st.device and not e.get("earlier")]
        cmds = [e["text"] for e in got if e["kind"] == "cmd"]
        gaps = [e for e in got if e["kind"] == "gap"]
        want = [c.replace(SECRET, "<redacted>") for c in st.typed]
        if not gaps:
            check(f"{st.device}: every typed command logged once, in order ({len(want)})", cmds == want,
                  f"missing {[c for c in want if c not in cmds][:5]}, extra {[c for c in cmds if c not in want][:5]}")
        else:
            say(f"{st.device}: {len(gaps)} flagged gap(s): {[g['text'] for g in gaps]}")
            it = iter(want)
            check(f"{st.device}: logged commands are in order and none invented (gaps flagged)",
                  all(c in it for c in cmds))
        errs = [e for e in got if e["kind"] == "out" and e.get("error")]
        check(f"{st.device}: each typo shows its IOS error", len(errs) >= 1)

    changes = [e for e in timeline if e.get("kind") == "change" and not e.get("ours")]
    typed_changes = [e for e in changes if e.get("via") != "reload"]
    check(f"every config change is attributed to typed commands ({len(typed_changes)} changes)",
          bool(typed_changes) and all(e.get("via") == "cli" and e.get("typed") for e in typed_changes),
          str([(e["device"], e["summary"], e.get("via")) for e in typed_changes if e.get("via") != "cli"]))

    leaked = [str(p) for p in STORE.rglob("*") if p.is_file() and SECRET.encode() in p.read_bytes()]
    check("the secret never reached the store", not leaked, str(leaked))

    events = [e["summary"] for e in timeline if e.get("kind") in ("startup", "reload") and e["device"] == "R1"]
    say(f"R1 events: {events}")
    check("write memory over a saved config was caught", any(s.startswith("startup-config overwritten") for s in events))
    check("erase startup-config was caught", any(s.startswith("startup-config erased") for s in events))
    check("the reload was caught, with the unsaved change kept",
          any(s.startswith("reloaded; changes not saved") for s in events))
    check("R1 never reported as removed while rebooting",
          not any(e.get("kind") == "removed" and e.get("device") == "R1" for e in timeline))
    check("the change the reload made is labelled as such",
          any(e.get("via") == "reload" and e["device"] == "R1" for e in changes))

    proc = subprocess.run([BIN, "log", "R1", "-n", "12"], capture_output=True, text=True, env=ENV, timeout=60)
    say("$ ciscopktrewind log R1 -n 12\n" + proc.stdout)
    proc = subprocess.run([BIN, "history", "-n", "12"], capture_output=True, text=True, env=ENV, timeout=60)
    say("$ ciscopktrewind history -n 12\n" + proc.stdout)

    # Leave the lab as found.
    s = pt_bridge.connect()
    try:
        PTLab(s).open_file(str(ROOT / "labs" / "test-lab.pkt"))
    finally:
        s.close()

    passed = sum(ok for _, ok in CHECKS)
    say(f"\nRESULT: {passed}/{len(CHECKS)} checks passed")
    res = ROOT / "proof" / "results" / f"{datetime.now(timezone.utc):%Y-%m-%d}-v0.2.md"
    res.write_text("\n".join(["```"] + LOG + ["```"]) + "\n")
    say(f"report: {res}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
