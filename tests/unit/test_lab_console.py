"""Watcher with the CLI log: attribution, reloads, startup-config events (offline)."""

import json
from pathlib import Path

import pytest

from ciscopktrewind.lab import Watcher, choose_undo, NothingToUndo
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import ConsoleRead, DeviceState, LabState

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
SHUT = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
DESC = SHUT.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n description gui\n", 1)
ID = DeviceIdentity("2911", "S1", "R1")


class Lab:
    """Builds successive reads: a config, the console text so far, uptime, startup."""

    def __init__(self):
        self.console, self.up, self.t = "R1#\n", 1000, 0

    def read(self, config, typed="", startup=None, booting=False, up=None):
        self.console += typed
        self.up = up if up is not None else self.up + 1000
        con = ConsoleRead(self.console + "R1#", "R1#", self.up, startup)
        devices = () if booting else (("R1", DeviceState(ID, config, None)),)
        return LabState(devices, (), (), (("R1", con),), ("R1",) if booting else ())


@pytest.fixture
def w(tmp_path):
    n = iter(range(100))
    store = SnapshotStore(tmp_path / "st")
    return Watcher(store, "a" * 16, clock=lambda: f"2026-12-01T10:00:{next(n):02d}Z", log=True)


def test_typed_commands_are_named(w):
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    out = w.poll(lab.read(SHUT, "R1#conf t\nEnter configuration commands\n"
                                "R1(config)#interface GigabitEthernet0/1\nR1(config-if)#shutdown\n"))
    assert out == ['10:00:01 R1: interface GigabitEthernet0/1: shutdown '
                   '(you typed "interface GigabitEthernet0/1", "shutdown")'.replace("10:00:01", out[0][:8])]
    e = w.store.timeline(w.lab_id)[-1]
    assert e["via"] == "cli" and e["typed"] == ["interface GigabitEthernet0/1", "shutdown"]


def test_change_without_typing_is_outside(w):
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    out = w.poll(lab.read(SHUT))
    assert out[0].endswith("(changed outside the CLI tab)")


def test_typos_and_show_commands_are_not_blamed(w):
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    out = w.poll(lab.read(SHUT, "R1#show ip int brief\nInterface...\nR1#conf t\n"
                                "R1(config)#interface GigabitEthernet0/1\nR1(config-if)#shutdown\n"
                                "R1(config-if)#exit\nR1(config)#do show run\n"))
    assert '"show' not in out[0] and '"exit"' not in out[0] and '"do show run"' not in out[0]


def test_secret_never_reaches_disk(w, tmp_path):
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    w.poll(lab.read(R1.replace("hostname R1", "hostname R1\nenable secret 5 $1$x$y"),
                    "R1#conf t\nR1(config)#enable secret hunter2\nR1(config)#ena s hunter3\n"))
    for f in (tmp_path / "st").rglob("*"):
        if f.is_file() and f.suffix in (".jsonl", ".json") and "snapshots" not in f.parts:
            assert "hunter" not in f.read_text(), f
    log, _ = w.store.console_log(w.lab_id)
    assert [e["text"] for e in log if e["kind"] == "cmd"][-2:] == ["enable secret <redacted>", "ena s <redacted>"]


def test_write_memory_then_erase(w):
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    w.poll(lab.read(SHUT, "R1#conf t\nR1(config)#interface GigabitEthernet0/1\nR1(config-if)#shutdown\n"))
    w.poll(lab.read(SHUT, "R1(config-if)#end\nR1#write memory\nBuilding configuration...\n[OK]\n"))
    assert w.startup_wanted() == ("R1",)                 # checked on the very next read
    out = w.poll(lab.read(SHUT, startup=SHUT))
    assert len(out) == 1 and 'startup-config overwritten (you typed "write memory")' in out[0]
    kept = w.store.timeline(w.lab_id)[-1]["from"]
    assert w.store.load(ID, kept).config_text == R1       # the old startup can be restored

    w.poll(lab.read(SHUT, "R1#erase startup-config\nErasing the nvram filesystem...\n[OK]\n"))
    out = w.poll(lab.read(SHUT, startup="startup-config is not present\n"))
    assert "startup-config erased" in out[0] and "kept as" in out[0]
    with pytest.raises(NothingToUndo, match="event, not a change"):
        choose_undo(w.store.timeline(w.lab_id), str(len(w.store.timeline(w.lab_id))))


def test_reload_with_unsaved_changes(w):
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    w.poll(lab.read(SHUT, "R1#conf t\nR1(config)#interface GigabitEthernet0/1\nR1(config-if)#shutdown\n"))
    out = w.poll(lab.read(None, "R1(config-if)#end\nR1#reload\nProceed with reload? [confirm]\n",
                          booting=True, up=5))
    assert len(out) == 1 and "R1: reloaded; changes not saved" in out[0] and "undo can bring them back" in out[0]
    assert w.poll(lab.read(None, booting=True, up=10)) == []      # not "removed", not repeated
    out = w.poll(lab.read(R1, "System Bootstrap...\n", up=20000))
    assert out[0].endswith("(loaded from startup-config by the reload)")
    t = w.store.timeline(w.lab_id)
    choice = choose_undo(t)                               # undo brings back the unsaved work
    assert choice.entry["via"] == "reload" and choice.entry["to"] != choice.entry["from"]
    out = w.poll(lab.read(DESC, "R1#conf t\n"))             # later changes are typed/outside again
    assert "(changed outside the CLI tab)" in out[0]


def test_reload_missed_but_uptime_dropped(w):
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    out = w.poll(lab.read(R1, up=3))
    assert out == [out[0]] and "R1: reloaded" in out[0] and "not saved" not in out[0]


def test_startup_checked_every_fifth_poll(w):
    lab = Lab()
    asked = []
    for _ in range(11):
        asked.append(w.startup_wanted())
        w.poll(lab.read(R1, startup=R1 if asked[-1] is True else None))
    assert [i for i, a in enumerate(asked) if a is True] == [0, 5, 10]


def test_resume_does_not_relog(tmp_path):
    store = SnapshotStore(tmp_path / "st")
    lab = Lab()
    lab.console = "".join(f"R1#show clock {i}\n*10:00\n" for i in range(40))
    w1 = Watcher(store, "a" * 16, log=True)
    w1.poll(lab.read(R1, startup=R1))
    first = len(store.console_log("a" * 16)[0])
    w2 = Watcher(store, "a" * 16, log=True)               # watching again later
    w2.poll(lab.read(R1, "R1#show version\n"))
    log, _ = store.console_log("a" * 16)
    assert [e["text"] for e in log[first:]] == ["show version"]


def test_no_log_keeps_old_wording_and_writes_nothing(tmp_path):
    store = SnapshotStore(tmp_path / "st")
    w = Watcher(store, "a" * 16)
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    out = w.poll(lab.read(SHUT, "R1(config-if)#shutdown\n"))
    assert out[0].endswith("interface GigabitEthernet0/1: shutdown")
    assert store.console_log("a" * 16) == ([], 0)


def test_change_during_a_log_gap_is_not_blamed_on_the_gui(w):
    lab = Lab()
    w.poll(lab.read(R1, startup=R1))
    lab.console = "X" * 300 + "\n"                         # the old text is gone: a gap
    out = w.poll(lab.read(SHUT))
    assert out[0].endswith("(cause unknown: some CLI text was lost)")
