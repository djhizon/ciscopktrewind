"""Fakes for package G tests (no tests here). A fake lab that keeps a tiny world, checks
Op guards the way PT must (serial + expected values, in the same call), and answers with a
scripted outcome per call: applied / refused-stale / expired / refused-missing / failed /
partial / duplicate / unknown-done (ran, reply lost) / unknown-not-done (never ran)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from ciscopktrewind import facts as factsmod
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.ops import OpResult
from ciscopktrewind.transports import DeviceState, LabState, TopoDevice, TopoLink, Topology, TransportError
from ciscopktrewind.model import VlanEntry
from ciscopktrewind.transports import TopoNote
from ciscopktrewind.verify import config_guard, fnv1a32, vlan_text

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
BROKEN = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
BROKEN2 = BROKEN.replace("hostname R1\n", "hostname R9\n", 1)
ID = DeviceIdentity("2911", "S1", "R1")
PC_ID = DeviceIdentity("PC-PT", "PC1SERIAL", "PC1")


def ios_apply(config: str, commands, vlans=None):
    """The few commands these tests need, done the way IOS would. Returns (config, vlans)."""
    table = None if vlans is None else {v.number: v.name for v in vlans}
    current_vlan = None
    for mode, cmd in commands:
        if table is not None and cmd.startswith("vlan ") and cmd[5:].isdigit():
            current_vlan = int(cmd[5:])
            table[current_vlan] = f"VLAN{current_vlan:04d}"
            continue
        if table is not None and cmd.startswith("no vlan "):
            table.pop(int(cmd[8:]), None)
            continue
        if table is not None and current_vlan is not None and cmd.startswith("name "):
            table[current_vlan] = cmd[5:]
            continue
        if cmd == "no shutdown":
            config = config.replace("interface GigabitEthernet0/1\n shutdown\n", "interface GigabitEthernet0/1\n", 1)
        elif cmd == "shutdown":
            config = config.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
        elif cmd.startswith("hostname "):
            import re
            config = re.sub(r"(?m)^hostname .*$", cmd, config, count=1)
    if table is None:
        return config, None
    return config, tuple(VlanEntry(n, nm) for n, nm in sorted(table.items()))


class FakeLab:
    def __init__(self, devices=(), hosts=(), topology=None, script=(), readback_config=True, restarting=()):
        self.restarting = tuple(restarting)
        self.devices = dict(devices)              # name -> DeviceState
        self.hosts = dict(hosts)
        self.topology = topology
        self.script = list(script)                # outcome per run() call; default "applied"
        self.readback_config = readback_config
        self.ran: list = []                       # every Op received
        self.reads: list[str] = []                # tiers read
        self.before_run = None                    # hook(lab, op): someone works between read and run
        self.after_run = None                     # hook(lab, op): someone works right after an op
        self.fail_reads_after = None              # raise on reads after this many

    # -- reading
    def read_lab(self, console=False, startup=(), tier="fast"):
        self.reads.append(tier)
        if self.fail_reads_after is not None and len(self.reads) > self.fail_reads_after:
            raise TransportError("bridge timed out")
        return LabState(tuple(self.devices.items()), (), (), hosts=tuple(self.hosts.items()),
                        topology=self.topology, restarting=self.restarting)

    # -- running
    def run(self, op):
        r = self._run(op)
        if self.after_run:
            self.after_run(self, op)
        return r

    def _run(self, op):
        self.ran.append(op)
        if self.before_run:
            self.before_run(self, op)
        what = self.script.pop(0) if self.script else "applied"
        if what in ("expired", "refused-missing", "failed"):
            return OpResult(op.op_id, what, "said no" if what != "expired" else "")
        if what == "unknown-not-done":
            return OpResult(op.op_id, "unknown", "no reply")
        stale = self._guard_fails(op)
        if stale:
            return OpResult(op.op_id, "refused-stale", stale)
        if what == "noop":                        # PT said applied, but the setter did nothing
            return OpResult(op.op_id, "applied")
        readback = self._do(op, partial=(what == "partial"))
        if what == "unknown-done":
            return OpResult(op.op_id, "unknown", "no reply")
        if what == "partial":
            return OpResult(op.op_id, "partial", "one command was rejected", readback)
        return OpResult(op.op_id, "applied", "", readback, duplicate=(what == "duplicate"))

    def _guard_fails(self, op) -> str:
        if op.kind == "ios_commands":
            st = self.devices[op.device_name]
            if st.identity.serial != op.guard.serial:
                return "serial"
            for k, v in op.guard.expect:
                if k == "config" and v != config_guard(st.config_text):
                    return "config changed"
                if k == "vlans" and v != fnv1a32(vlan_text(st.vlans or ())):
                    return "VLANs changed"
            return ""
        if op.kind in ("set_facts", "remove_facts"):
            st = self.hosts[op.device_name]
            cur = dict(st.facts)
            for k, v in op.guard.expect:
                if cur.get(k) != v:
                    return f"{k} changed"
            return ""
        return self._canvas_guard(op)

    def _canvas_guard(self, op) -> str:
        """Canvas guards as ops.Guard documents them: serial, link:, peer_link:, name_free:."""
        topo = self.topology
        if not op.device_name:
            return ""
        by_name = {d.name: d for d in topo.devices}
        me = by_name.get(op.device_name)
        if me is None:
            return "device not found"
        if op.guard.serial is not None and me.serial != op.guard.serial:
            return "serial"

        def peer_of(dev, port):
            for lk in topo.links:
                for (k1, p1), (k2, p2) in (((lk.a_key, lk.a_port), (lk.b_key, lk.b_port)),
                                           ((lk.b_key, lk.b_port), (lk.a_key, lk.a_port))):
                    if k1 == dev.key and p1 == port:
                        other = next((d for d in topo.devices if d.key == k2), None)
                        return f"{other.name if other else ''}:{p2}"
            return ""
        for k, v in op.guard.expect:
            if k.startswith("link:") and peer_of(me, k[5:]) != v:
                return f"{k} is {peer_of(me, k[5:]) or 'free'}"
            if k.startswith("peer_link:"):
                dev_name, port = k[10:].rsplit(":", 1)
                dev = by_name.get(dev_name)
                if dev is None or peer_of(dev, port) != v:
                    return f"{k} not as expected"
            if k.startswith("name_free:"):
                holders = [d for d in topo.devices if d.name == k[10:] and d.serial != op.guard.serial]
                if bool(not holders) != bool(v):
                    return f"{k} not as expected"
        return ""

    def _do(self, op, partial=False):
        if op.kind == "ios_commands":
            st = self.devices[op.device_name]
            cmds = op.args["commands"]
            if partial:
                cmds = cmds[:-1]                  # the last command was rejected
            new, vl = ios_apply(st.config_text, cmds, st.vlans)
            self.devices[op.device_name] = replace(st, config_text=new, vlans=vl)
            if not self.readback_config:
                return ()
            return (("config", config_guard(new)),) + ((("vlans", fnv1a32(vlan_text(vl))),) if vl is not None else ())
        if op.kind in ("set_facts", "remove_facts"):
            st = self.hosts[op.device_name]
            cur = dict(st.facts)
            if op.kind == "set_facts":
                cur.update({k: v for k, v in op.args["facts"]})
            else:
                for k in op.args["keys"]:
                    cur.pop(k, None)
            self.hosts[op.device_name] = replace(st, facts=tuple(sorted(cur.items())))
            return ()
        topo = self.topology
        notes = {n.id: n for n in topo.notes}
        if op.kind == "note_add":
            nid = f"{{note-{len(notes) + 1}}}"
            notes[nid] = TopoNote(nid, op.args["text"], op.args["x"], op.args["y"])
        elif op.kind == "note_remove":
            notes.pop(op.args["note_id"], None)
        elif op.kind == "note_change":
            notes[op.args["note_id"]] = replace(notes[op.args["note_id"]], text=op.args["text"])
        elif op.kind == "description_set":
            self.topology = replace(topo, description=op.args["text"])
            return ()
        if op.kind.startswith("note_"):
            self.topology = replace(topo, notes=tuple(sorted(notes.values(), key=lambda n: n.id)))
            return ()
        devs = {d.key: d for d in topo.devices}
        links = list(topo.links)
        by_name = {d.name: d for d in topo.devices}
        me = by_name.get(op.device_name)
        if op.kind == "link_create":
            a = (me.key, op.args["a_port"])
            b = (op.args["b_key"], op.args["b_port"])
            (ak, ap), (bk, bp) = sorted([a, b])
            links.append(TopoLink(ak, ap, bk, bp, str(op.args["cable"])))
        elif op.kind == "link_delete":
            links = [lk for lk in links if not ((lk.a_key == me.key and lk.a_port == op.args["a_port"])
                                               or (lk.b_key == me.key and lk.b_port == op.args["a_port"]))]
        elif op.kind == "device_rename":
            devs[me.key] = replace(me, name=op.args["new_name"])
        elif op.kind == "device_move":
            devs[me.key] = replace(me, x=op.args["x"], y=op.args["y"])
        elif op.kind == "device_power":
            devs[me.key] = replace(me, power=op.args["on"])
        elif op.kind == "device_remove":
            devs.pop(me.key)
            links = [lk for lk in links if me.key not in (lk.a_key, lk.b_key)]
        self.topology = Topology(tuple(sorted(devs.values(), key=lambda d: d.key)), tuple(sorted(links,
                                 key=lambda lk: (lk.a_key, lk.a_port, lk.b_key, lk.b_port))),
                                 topo.notes, topo.description)
        return ()


def ios_lab(config=BROKEN, **kw) -> FakeLab:
    return FakeLab(devices={"R1": DeviceState(ID, config, None)}, **kw)


def topo_device(key, name, x=10.0, y=20.0, power=True, serial="S"):
    return TopoDevice(key, name, "PC-PT", serial, 8, x, y, power)


# --- facts engine stand-ins (package C writes the real ones; G tests its own logic) -------

def fake_inverse(changes):
    out, cant = [], []
    for c in changes:
        spec = factsmod.spec_for(c.key)
        if spec is None or spec.undo == "no" or (spec.undo == "add-only" and c.before is None):
            cant.append(c.key)
        else:
            out.append(factsmod.FactChange(c.key, c.after, c.before))
    return tuple(out), tuple(cant)


def fake_diff(before, after, unread=()):
    b, a = dict(before), dict(after)
    keys = sorted(set(b) | set(a))
    return tuple(factsmod.FactChange(k, b.get(k), a.get(k)) for k in keys
                 if b.get(k) != a.get(k) and not any(k.startswith(p) for p in unread))


def fake_to_ops(device_key, device_name, serial, changes, expect):
    from ciscopktrewind.ops import Guard, Op
    cur = dict(expect)
    ops = []
    for i, c in enumerate(changes):
        g = Guard(serial=serial, expect=((c.key, cur.get(c.key)),) if c.key in cur else ())
        if c.after is None:
            ops.append(Op(f"f{i}-{id(c)}", "remove_facts", device_key, device_name, {"keys": [c.key]}, g))
        else:
            ops.append(Op(f"f{i}-{id(c)}", "set_facts", device_key, device_name, {"facts": [[c.key, c.after]]}, g))
    return tuple(ops)


def fake_verify(wanted, readback):
    rb = dict(readback)
    return tuple(c.key for c in wanted if rb.get(c.key) != c.after)


def patch_facts(monkeypatch):
    monkeypatch.setattr(factsmod, "inverse", fake_inverse)
    monkeypatch.setattr(factsmod, "diff", fake_diff)
    monkeypatch.setattr(factsmod, "to_ops", fake_to_ops)
    monkeypatch.setattr(factsmod, "verify", fake_verify)
