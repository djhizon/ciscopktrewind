"""selftest against a fake lab that behaves like Packet Tracer for the Ops it uses."""

import re

import pytest

from ciscopktrewind import codes, selftest
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.ops import OpResult
from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import DeviceState, LabState, TopoDevice, TopoLink, Topology, TransportError
from ciscopktrewind.transports.pt import topo_key

R1_CONFIG = "hostname R1\n!\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n!\nend\n"


class FakeLab:
    """Routers keep a config; PCs/servers keep facts; the canvas keeps devices and cables.
    `broken` lists Op kinds that answer "applied" but change nothing."""

    def __init__(self, broken=(), extra=None):
        self.ios = {"R1": {"model": "2911", "serial": "SR1", "type": 0, "x": 300.0, "y": 200.0,
                           "config": R1_CONFIG}}
        self.hosts = {"PC1": self._host("PC-PT", "SPC1", 8, 100.0, 300.0, server=False)}
        self.hosts["PC1"]["facts"].update({"port.FastEthernet0.ip": "10.0.0.10",
                                           "port.FastEthernet0.mask": "255.255.255.0",
                                           "host.gateway": "10.0.0.1"})
        self.links = [("PC1", "FastEthernet0", "R1", "GigabitEthernet0/0", "8100")]
        self.broken = set(broken)
        self.extra = extra or {}
        self.added = 0
        self.ops = []
        self.closed = False

    @staticmethod
    def _host(model, serial, typ, x, y, server):
        facts = {"port.FastEthernet0.ip": "", "port.FastEthernet0.mask": "", "host.gateway": "",
                 "host.dns": "", "host.power": True}
        if server:
            facts.update({"svc.dns.enabled": False, "svc.http.enabled": True})
        return {"model": model, "serial": serial, "type": typ, "x": x, "y": y, "facts": facts, "server": server}

    # -- what selftest adds -------------------------------------------------------------
    def selftest_add_device(self, dev_type, model, name, x, y):
        if "add" in self.broken:
            raise TransportError(f"Packet Tracer didn't add {name}")
        self.added += 1
        self.hosts[name] = self._host(model, f"SNEW{self.added}", dev_type, float(x), float(y),
                                      server=dev_type == selftest.SRV_TYPE)
        hook = self.extra.get("after_add")
        if hook:
            hook(self)

    # -- LabTransport --------------------------------------------------------------------
    def _all(self):
        return {**{n: d for n, d in self.ios.items()}, **{n: d for n, d in self.hosts.items()}}

    def _key(self, name):
        d = self._all()[name]
        return topo_key(d["model"], d["serial"], name)[0]

    def read_lab(self, console=False, startup=(), tier="fast"):
        if self.extra.get("read_fails"):
            raise TransportError("no reply")
        devices = tuple((n, DeviceState(DeviceIdentity(d["model"], d["serial"], n), d["config"], None))
                        for n, d in sorted(self.ios.items()))
        hosts = []
        for n, d in sorted(self.hosts.items()):
            facts = {k: v for k, v in d["facts"].items() if tier == "full" or not k.startswith("svc.")}
            unread = ("svc.",) if d["server"] and tier == "fast" else ()
            hosts.append((n, DeviceState(DeviceIdentity(d["model"], d["serial"], n), "", None,
                                         tuple(sorted(facts.items())), unread)))
        topo_devs = []
        for n, d in self._all().items():
            key, weak = topo_key(d["model"], d["serial"], n)
            topo_devs.append(TopoDevice(key, n, d["model"], d["serial"], d["type"], d["x"], d["y"], True, weak))
        links = []
        for n1, p1, n2, p2, cable in self.links:
            (ak, ap), (bk, bp) = sorted(((self._key(n1), p1), (self._key(n2), p2)))
            links.append(TopoLink(ak, ap, bk, bp, cable))
        topo = Topology(tuple(sorted(topo_devs, key=lambda t: (t.key, t.name))),
                        tuple(sorted(links, key=lambda lk: (lk.a_key, lk.a_port, lk.b_key, lk.b_port))), (), "lab")
        others = tuple((n, d["model"], d["serial"]) for n, d in sorted(self.hosts.items()))
        return LabState(devices, others, tuple(self.links), hosts=tuple(hosts), topology=topo, tier=tier)

    def run(self, op):
        self.ops.append(op)
        devs = self._all()
        d = devs.get(op.device_name)
        if d is None:
            return OpResult(op.op_id, "refused-missing", "no such device")
        if op.guard.serial is not None and d["serial"] != op.guard.serial:
            return OpResult(op.op_id, "refused-stale", "a different device has that name now")
        facts = d.get("facts", {})
        for k, v in op.guard.expect:
            if op.kind in ("set_facts", "remove_facts") and facts.get(k) != v:
                return OpResult(op.op_id, "refused-stale", f"{k} changed")
        if op.kind in self.broken:
            return OpResult(op.op_id, "applied")
        a = op.args
        if op.kind == "set_facts":
            facts.update({k: v for k, v in a["facts"]})
        elif op.kind == "remove_facts":
            for k in a["keys"]:
                facts.pop(k, None)
        elif op.kind == "link_create":
            self.links.append((op.device_name, a["a_port"], a["b_name"], a["b_port"], str(a["cable"])))
        elif op.kind == "link_delete":
            self.links = [lk for lk in self.links if not ((lk[0], lk[1]) == (op.device_name, a["a_port"]) or
                                                          (lk[2], lk[3]) == (op.device_name, a["a_port"]))]
        elif op.kind == "device_rename":
            new = a["new_name"]
            table = self.hosts if op.device_name in self.hosts else self.ios
            table[new] = table.pop(op.device_name)
            self.links = [tuple(new if x == op.device_name else x for x in lk) for lk in self.links]
        elif op.kind == "device_remove":
            (self.hosts if op.device_name in self.hosts else self.ios).pop(op.device_name)
            self.links = [lk for lk in self.links if op.device_name not in (lk[0], lk[2])]
        else:
            return OpResult(op.op_id, "failed", "not supported by the fake")
        return OpResult(op.op_id, "applied")

    def save_to_bytes(self):
        if self.extra.get("save_fails"):
            raise TransportError("the save point came back incomplete")
        return b"PKT-BYTES"

    def active_file(self):
        return "/Users/alice/labs/lab one.pkt"

    def close(self):
        self.closed = True


def go(tmp_path, lab, **kw):
    lines = []
    store = kw.pop("store", None) or SnapshotStore(tmp_path / "store")
    code, text = selftest.run(lambda: (lab, lab.close), out=lines.append, store=store,
                              report_dir=tmp_path / "reports", versions=lambda: ["  ok  Python: 3.13 (tested)"],
                              **kw)
    return code, text, "\n".join(lines), store


def test_everything_passes_and_the_lab_is_left_as_it_was(tmp_path):
    lab = FakeLab()
    before = (dict(lab.ios["R1"]), {k: dict(v["facts"]) for k, v in lab.hosts.items()}, list(lab.links))
    code, text, printed, store = go(tmp_path, lab)
    assert code == codes.OK, text
    assert "FAIL" not in text
    for what in ("read the lab (fast)", "read the lab (full)", "save point of the whole lab",
                 "IP address on SELFTEST-PC: undone", "default gateway on SELFTEST-PC: back as before",
                 "DNS record on SELFTEST-SRV: seen", "cable SELFTEST-PC to SELFTEST-SRV: undone",
                 "rename SELFTEST-PC: back as before", "remove SELFTEST-PC", "remove SELFTEST-SRV",
                 "every other device, cable and note is exactly as before"):
        assert f"PASS  {what}" in text, what
    assert (dict(lab.ios["R1"]), {k: dict(v["facts"]) for k, v in lab.hosts.items()}, list(lab.links)) == before
    assert lab.closed
    # every change went through guarded Ops, and nothing was typed into IOS
    kinds = {op.kind for op in lab.ops}
    assert kinds >= {"set_facts", "link_create", "link_delete", "device_rename", "device_remove"}
    assert "ios_commands" not in kinds
    # the report file
    path = re.search(r"Send this file to the maintainer: (.+)$", printed).group(1)
    assert open(path, encoding="utf-8").read() == text
    assert "ciscopktrewind rewind" not in text


def test_the_save_point_is_taken_first_and_is_labelled(tmp_path):
    lab = FakeLab()
    code, text, _, store = go(tmp_path, lab)
    lab_id = selftest._lab_id(store, lab.read_lab(tier="full"))
    points = store.checkpoints(lab_id)
    assert len(points) == 1 and points[0]["label"].startswith("selftest-")
    assert store.checkpoint_bytes(lab_id, points[0]["name"]) == b"PKT-BYTES"
    assert text.index("save point of the whole lab") < text.index("add SELFTEST-PC")


def test_a_failed_undo_keeps_going_cleans_up_and_offers_rewind(tmp_path):
    lab = FakeLab(broken={"link_delete"})
    code, text, _, _ = go(tmp_path, lab)
    assert code == codes.FAILED
    assert "FAIL  cable SELFTEST-PC to SELFTEST-SRV: undone" in text
    assert "PASS  rename SELFTEST-PC: back as before" in text          # kept going
    assert "PASS  the test devices are gone" in text
    assert not any(n.startswith("SELFTEST") for n in lab.hosts)
    assert re.search(r'ciscopktrewind rewind "selftest-\d{8}-\d{6}"', text)


def test_a_change_that_doesnt_take_is_reported_and_the_rest_still_runs(tmp_path):
    lab = FakeLab(broken={"set_facts"})
    code, text, _, _ = go(tmp_path, lab)
    assert code == codes.FAILED
    assert "FAIL  IP address on SELFTEST-PC: seen" in text
    assert "PASS  cable SELFTEST-PC to SELFTEST-SRV: back as before" in text
    assert "PASS  every other device, cable and note is exactly as before" in text


def test_another_device_changing_meanwhile_is_named(tmp_path):
    def touch(lab):
        lab.ios["R1"]["config"] = R1_CONFIG.replace("10.0.0.1", "10.0.0.2")
    code, text, _, _ = go(tmp_path, FakeLab(extra={"after_add": touch}))
    assert code == codes.FAILED
    assert "FAIL  every other device, cable and note is exactly as before: different now: R1's configuration" in text


def test_no_connection_gives_the_staged_diagnosis(tmp_path):
    asked = []

    def factory():
        raise TransportError("Packet Tracer isn't connected")

    lines = []
    code, text = selftest.run(factory, out=lines.append, store=SnapshotStore(tmp_path / "s"),
                              report_dir=tmp_path / "r", versions=lambda: [],
                              diagnose=lambda running: asked.append(running) or "Packet Tracer isn't running.",
                              running=lambda: False)
    assert code == codes.UNREACHABLE and asked == [False]
    assert "FAIL  connect to Packet Tracer: Packet Tracer isn't running. Then run: ciscopktrewind setup" in text
    assert "Send this file to the maintainer:" in lines[-1]


def test_refuses_while_start_is_watching(tmp_path):
    lab = FakeLab()
    store = SnapshotStore(tmp_path / "store")
    lab_id = selftest._lab_id(store, lab.read_lab(tier="full"))
    with store.lock(lab_id, "watch"):
        code, text, _, _ = go(tmp_path, lab, store=store)
    assert code == codes.REFUSED and "ciscopktrewind stop" in text
    assert lab.added == 0 and lab.ops == []


def test_refuses_with_leftover_test_devices(tmp_path):
    lab = FakeLab()
    lab.hosts[selftest.PC] = FakeLab._host("PC-PT", "OLD", 8, 0.0, 0.0, server=False)
    code, text, _, _ = go(tmp_path, lab)
    assert code == codes.REFUSED and "Delete it in Packet Tracer" in text and lab.ops == []


def test_no_save_point_means_no_changes(tmp_path):
    lab = FakeLab(extra={"save_fails": True})
    code, text, _, _ = go(tmp_path, lab)
    assert code == codes.FAILED and "selftest changed nothing" in text
    assert lab.added == 0 and lab.ops == []


def test_devices_that_cant_be_added_are_reported(tmp_path):
    lab = FakeLab(broken={"add"})
    code, text, _, _ = go(tmp_path, lab)
    assert code == codes.FAILED and "FAIL  add SELFTEST-PC" in text and "FAIL  both test devices" in text
    assert lab.ops == []


def test_an_unreadable_lab_changes_nothing(tmp_path):
    lab = FakeLab(extra={"read_fails": True})
    code, text, _, _ = go(tmp_path, lab)
    assert code == codes.FAILED and "changed nothing" in text and lab.added == 0


@pytest.mark.parametrize("raw, hidden", [
    ("report in /Users/alice/Downloads/x.txt", "alice"),
    (r"python at C:\Users\bob\AppData\Local\python.exe", "bob"),
    ("/home/carol/.local/state", "carol"),
    ("GET /status?t=abcDEF123&rid=1", "abcDEF123"),
    ("token " + "a" * 40, "a" * 40),
    (" password 0 hunter2", "hunter2"),
])
def test_report_redaction(raw, hidden):
    out = selftest.redact_report(raw, home="/Users/alice")
    assert hidden not in out


def test_the_home_folder_becomes_a_tilde(tmp_path):
    lab = FakeLab()
    lines = []
    code, text = selftest.run(lambda: lab, out=lines.append, store=SnapshotStore(tmp_path / "s"),
                              report_dir=tmp_path / "r", home="/Users/alice",
                              versions=lambda: ["  ok  Python program: /Users/alice/.local/pipx/python (arm64)"])
    assert "~/.local/pipx/python" in text and "alice" not in text


def test_the_real_add_call_quotes_every_value_and_checks_the_reply():
    sent = []

    class PTLike:
        def _call(self, js, timeout=None):
            sent.append(js)
            return {"ok": True, "name": 'SELF"TEST'}

    selftest._add_device(PTLike(), 8, "PC-PT", 'SELF"TEST', 60, 60)
    js = sent[0]
    assert 'lw.addDevice(8,"PC-PT",60.0,60.0)' in js and 'd.setName("SELF\\"TEST")' in js
    assert "skipBoot" in js and "reportResult(" in js

    class Refused(PTLike):
        def _call(self, js, timeout=None):
            return {"ok": False}

    with pytest.raises(TransportError):
        selftest._add_device(Refused(), 9, "Server-PT", "SELFTEST-SRV", 1, 1)


def test_others_fingerprint_handles_real_vlan_entries():
    # Regression (real PT run): a switch's VLAN table holds VlanEntry objects, not tuples.
    from ciscopktrewind.model import DeviceIdentity, VlanEntry
    from ciscopktrewind.selftest import _others
    from ciscopktrewind.transports import DeviceState, LabState
    sw = DeviceState(DeviceIdentity("2960", "S1", "SW1"), "hostname SW1\n", (VlanEntry(1, "default"), VlanEntry(10, "STAFF")))
    fp, names = _others(LabState((("SW1", sw),), (), ()), set())
    assert len(fp) == 1 and "SW1's configuration" in names.values()
    sw2 = DeviceState(sw.identity, sw.config_text, (VlanEntry(1, "default"), VlanEntry(10, "HR")))
    assert _others(LabState((("SW1", sw2),), (), ()), set())[0] != fp
