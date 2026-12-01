"""The published pass rate: ciscopktrewind restores on real Cisco Packet Tracer.

Every trial: capture a known-good state, type a student mistake (or several),
then run the real restore (`ciscopktrewind.apply.restore` over PTTransport) and
record what happened. A trial counts as:
  pass  restore says "verified" (no rejected command, device back to the snapshot);
  fail  anything else (rejected command, mismatch, refusal, error);
  void  the mistake itself didn't take (PT rejected it, or it changed nothing),
        so there was nothing to undo. Voids are reported, never counted as passes.

Usage (needs `pip install 'ciscopktrewind[pt]'`, PT open with R1 = 2911 and SW1 = 2960
as in corpus/pt-9.0.0, and the MCP Control Center connected):

    python proof/run_pt.py                     # every fixed case
    python proof/run_pt.py --random 50 --seed 7

Writes proof/results/<date>-<seed>.md and prints a summary.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ciscopktrewind import __version__
from ciscopktrewind.apply import RestoreRefused, restore
from ciscopktrewind.store import SnapshotStore, new_snapshot
from ciscopktrewind.transports import TransportError
from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.pt import PTTransport

# What a student types (indented = inside the sub-mode opened above). Grouped by
# device. `conflicts` names mistakes that can't be combined in one trial.
CATALOG: dict[str, dict[str, list[str]]] = {
    "R1": {
        "shutdown wrong port": ["interface GigabitEthernet0/1", " shutdown"],
        "removed OSPF network": ["router ospf 1", " no network 10.0.0.0 0.0.0.3 area 0"],
        "wrong wildcard mask": ["router ospf 1", " no network 192.168.1.0 0.0.0.255 area 0",
                                " network 192.168.1.0 0.0.0.254 area 0"],
        "changed interface IP": ["interface GigabitEthernet0/1", " ip address 10.0.0.2 255.255.255.252"],
        "ACL applied wrong direction": ["interface GigabitEthernet0/0", " no ip access-group 101 in",
                                        " ip access-group 101 out"],
        "removed whole OSPF process": ["no router ospf 1"],
        "extra static route": ["ip route 0.0.0.0 0.0.0.0 10.0.0.9"],
        "numbered ACL: added deny-all line": ["access-list 101 deny ip any any"],
        "numbered ACL: lost first line": ["no access-list 101", "access-list 101 permit ip any any"],
        "deleted ACL still applied": ["no access-list 101"],
        "changed vty password": ["line vty 0 4", " password class"],
        "deleted DHCP pool": ["no ip dhcp pool LAN1"],
        "changed banner": ["banner motd #Hacked by a typo#"],
        "extra ACL applied to a port": ["access-list 102 permit ip any any",
                                        "interface GigabitEthernet0/2", " ip access-group 102 in"],
        "wrong description on a port": ["interface GigabitEthernet0/0", " description oops wrong port"],
        "changed hostname": ["hostname R1-OOPS"],
        "OSPF router-id changed": ["router ospf 1", " router-id 9.9.9.9"],
    },
    "SW1": {
        "deleted VLAN": ["no vlan 20"],
        "renamed VLAN": ["vlan 10", " name WRONG"],
        "port in wrong VLAN": ["interface FastEthernet0/1", " switchport access vlan 20"],
        "port shut down": ["interface FastEthernet0/2", " shutdown"],
        "extra VLAN": ["vlan 99", " name EXTRA"],
    },
}
# Mistakes that touch the same thing and can't both happen in one trial.
CONFLICTS = [
    {"removed OSPF network", "wrong wildcard mask", "removed whole OSPF process", "OSPF router-id changed"},
    {"numbered ACL: added deny-all line", "numbered ACL: lost first line", "deleted ACL still applied"},
    {"shutdown wrong port", "changed interface IP"},
    {"deleted VLAN", "port in wrong VLAN"},
]


@dataclass
class Trial:
    device: str
    mistakes: list[str]
    result: str = ""
    detail: str = ""
    exact: bool = False
    commands: int = 0


def type_lines(t: PTTransport, lines: list[str]) -> list[int]:
    cmds = [("" if l[:1].isspace() else "global", l.strip()) for l in lines]
    return [r.status for r in t.apply(cmds)]


def run_trial(t: PTTransport, good, store: SnapshotStore, trial: Trial) -> None:
    # Start from the good state (restoring with ciscopktrewind itself; must verify).
    back = restore(t, good, store, source="proof reset")
    if back.outcome not in ("verified", "nothing-to-do"):
        raise SystemExit(f"could not reset {trial.device} before {trial.mistakes}: {back.detail}")
    before = t.read_state()
    statuses = []
    for m in trial.mistakes:
        statuses += type_lines(t, CATALOG[trial.device][m])
    after_mistake = t.read_state()
    if any(s != 0 for s in statuses) or (after_mistake.config_text, after_mistake.vlans) == (before.config_text, before.vlans):
        trial.result, trial.detail = "void", f"mistake statuses {statuses}"
        return
    try:
        r = restore(t, good, store, source="proof")
    except (RestoreRefused, TransportError) as exc:
        trial.result, trial.detail = "fail", f"{type(exc).__name__}: {exc}"
        return
    trial.commands = len(r.applied)
    trial.exact = bool(r.verification and r.verification.exact)
    trial.result = "pass" if r.outcome == "verified" else "fail"
    trial.detail = r.detail + (f"; rejected {[c.command for c in r.rejected]}" if r.rejected else "") + \
        (f"; still different {list(r.verification.residual)}" if r.verification and r.verification.residual else "")


def random_trials(n: int, seed: int) -> list[Trial]:
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        device = rng.choice(sorted(CATALOG))
        names = sorted(CATALOG[device])
        k = rng.randint(1, 3)
        picked: list[str] = []
        for name in rng.sample(names, len(names)):
            if len(picked) == k:
                break
            if any(name in c and any(p in c for p in picked) for c in CONFLICTS):
                continue
            picked.append(name)
        out.append(Trial(device, picked))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--random", type=int, default=0, help="also run N random combinations")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--fixed-only", action="store_true")
    a = ap.parse_args()

    sender = pt_bridge.connect()
    try:
        transports = {d: PTTransport(d, sender) for d in CATALOG}
        version = sender("reportResult(String(ipc.appWindow().getVersion()))", 10) or "?"
        store = SnapshotStore(tempfile.mkdtemp() + "/store")
        goods = {}
        for d, t in transports.items():
            st = t.read_state()
            goods[d] = new_snapshot(st.config_text, st.vlans or (), st.identity, source="proof: good state")
        trials = [Trial(d, [m]) for d in CATALOG for m in CATALOG[d]]
        if a.random and not a.fixed_only:
            trials += random_trials(a.random, a.seed)
        for i, tr in enumerate(trials, 1):
            run_trial(transports[tr.device], goods[tr.device], store, tr)
            print(f"[{i:>3}/{len(trials)}] {tr.result.upper():<4} {tr.device} {' + '.join(tr.mistakes)}"
                  f"{'' if tr.result == 'pass' else '  -- ' + tr.detail}", flush=True)
        for d, t in transports.items():
            restore(t, goods[d], store, source="proof: leave the lab as found")
    finally:
        sender.close()

    counts = {k: sum(t.result == k for t in trials) for k in ("pass", "fail", "void")}
    scored = counts["pass"] + counts["fail"]
    rate = f"{100 * counts['pass'] / scored:.1f}%" if scored else "n/a"
    now = datetime.now(timezone.utc)
    lines = [
        f"# Proof run {now:%Y-%m-%d %H:%M} UTC",
        "",
        f"- ciscopktrewind {__version__}, Cisco Packet Tracer {json.loads(version) if version.startswith(chr(34)) else version}, "
        f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
        f"- Devices: R1 (2911), SW1 (2960-24TT). Random trials: {a.random} (seed {a.seed}).",
        f"- **{counts['pass']} pass, {counts['fail']} fail, {counts['void']} void: {rate} of scored trials verified.**",
        f"- Identical text after restore: {sum(t.exact for t in trials if t.result == 'pass')} of {counts['pass']} passes "
        "(the rest are the same configuration with lines the device reordered).",
        "",
        "| # | Result | Device | Mistake(s) | Commands typed | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for i, t in enumerate(trials, 1):
        lines.append(f"| {i} | {t.result} | {t.device} | {' + '.join(t.mistakes)} | {t.commands} | "
                     f"{t.detail.replace('|', '/')} |")
    out = Path(__file__).with_name("results") / f"{now:%Y-%m-%d}-seed{a.seed}-n{a.random}.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(lines) + "\n")
    print(f"\n{counts['pass']} pass / {counts['fail']} fail / {counts['void']} void ({rate}) -> {out}")
    return 0 if counts["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
