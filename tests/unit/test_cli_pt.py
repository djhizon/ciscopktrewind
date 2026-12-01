"""`ciscopktrewind pt ...` with a scripted device instead of Packet Tracer."""

from pathlib import Path

import pytest

from ciscopktrewind import cli, codes
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.transports import CommandResult, DeviceState, TransportError

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
BROKEN = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
ID = DeviceIdentity("2911", "FTX1", "R1")


class Device:
    def __init__(self, states, fail_at=()):
        self.states, self.fail_at, self.reads, self.typed = list(states), set(fail_at), 0, []

    def read_state(self):
        self.reads += 1
        if self.reads in self.fail_at:
            raise TransportError("bridge timed out")
        return DeviceState(ID, self.states[min(self.reads - 1, len(self.states) - 1)], None)

    def apply(self, commands):
        self.typed += commands
        return [CommandResult(c, 0) for _, c in commands]


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "state"))


def use(monkeypatch, device):
    closed = []
    monkeypatch.setattr(cli, "_connect_pt", lambda name: (device, lambda: closed.append(name)))
    return closed


def saved_id(capsys):
    return capsys.readouterr().out.split()[1]


def test_snapshot_and_history(monkeypatch, capsys):
    closed = use(monkeypatch, Device([R1]))
    assert cli.main(["pt", "snapshot", "R1"]) == 0
    sid = saved_id(capsys)
    cli.main(["pt", "history", "R1"])
    assert sid in capsys.readouterr().out
    assert closed == ["R1", "R1"]                       # bridge released every time


def test_restore_shows_plan_and_needs_yes_off_a_terminal(monkeypatch, capsys):
    use(monkeypatch, Device([R1]))
    cli.main(["pt", "snapshot", "R1"])
    sid = saved_id(capsys)
    dev = Device([BROKEN])
    use(monkeypatch, dev)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["pt", "restore", "R1", "--to", sid[:8]]) == 1
    out = capsys.readouterr()
    assert "interface GigabitEthernet0/1: no shutdown" in out.out and "--yes" in out.err
    assert dev.typed == []


def test_restore_with_yes_types_and_verifies(monkeypatch, capsys):
    use(monkeypatch, Device([R1]))
    cli.main(["pt", "snapshot", "R1"])
    sid = saved_id(capsys)
    dev = Device([BROKEN] * 4 + [R1])     # identify, preview, plan, change check, then read back
    use(monkeypatch, dev)
    assert cli.main(["pt", "restore", "R1", "--to", sid, "--yes"]) == 0
    assert "verified" in capsys.readouterr().out
    assert dev.typed == [("global", "interface GigabitEthernet0/1"), ("", "no shutdown")]


def test_restore_typed_no_cancels(monkeypatch, capsys):
    use(monkeypatch, Device([R1]))
    cli.main(["pt", "snapshot", "R1"])
    sid = saved_id(capsys)
    dev = Device([BROKEN])
    use(monkeypatch, dev)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert cli.main(["pt", "restore", "R1", "--to", sid]) == 1
    assert "cancelled" in capsys.readouterr().out and dev.typed == []


def test_dry_run(monkeypatch, capsys):
    use(monkeypatch, Device([R1]))
    cli.main(["pt", "snapshot", "R1"])
    sid = saved_id(capsys)
    dev = Device([BROKEN])
    use(monkeypatch, dev)
    assert cli.main(["pt", "restore", "R1", "--to", sid, "--dry-run"]) == 0
    assert dev.typed == []


def test_watch_saves_on_change_only(monkeypatch, capsys):
    dev = Device([R1, R1, BROKEN, BROKEN, R1])
    use(monkeypatch, dev)
    monkeypatch.setattr("time.sleep", lambda s: None)
    assert cli.main(["pt", "watch", "R1", "--max-polls", "5"]) == 0
    out = capsys.readouterr().out
    assert out.count("starting point saved") == 1
    assert out.count("change(s)") == 2                  # broke it, then fixed it
    assert "interface GigabitEthernet0/1: shutdown" in out


def test_watch_survives_a_bridge_blip(monkeypatch, capsys):
    dev = Device([R1, R1, R1, BROKEN], fail_at={2, 3})
    use(monkeypatch, dev)
    monkeypatch.setattr("time.sleep", lambda s: None)
    cli.main(["pt", "watch", "R1", "--max-polls", "4"])
    out = capsys.readouterr().out
    assert out.count("can't read") == 1                 # reported once, not every poll
    assert "change(s)" in out


def test_missing_extra_is_a_one_line_error(monkeypatch, capsys):
    def no_extra(name):
        raise TransportError("live Packet Tracer commands need the optional extra: pip install 'ciscopktrewind[pt]'")
    monkeypatch.setattr(cli, "_connect_pt", no_extra)
    assert cli.main(["pt", "snapshot", "R1"]) == codes.UNREACHABLE   # 0.3: exit codes per codes.py
    assert "ciscopktrewind[pt]" in capsys.readouterr().err
