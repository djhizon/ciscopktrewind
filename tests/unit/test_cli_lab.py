"""`ciscopktrewind start | history | undo` with a scripted lab instead of Packet Tracer."""

import re
from pathlib import Path

import pytest

from ciscopktrewind import cli, codes
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.transports import CommandResult, DeviceState, LabState

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()
SHUT = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
ID = DeviceIdentity("2911", "S1", "R1")


class FakeLab:
    """read_lab() replays R1 configs; the device it hands out applies a restore by
    jumping to the target text (enough to check the flow, not IOS itself)."""

    def __init__(self, texts):
        self.texts = list(texts)
        self.current = self.texts[0]
        self.typed = []

    def read_lab(self, console=False, startup=()):
        if self.texts:
            self.current = self.texts.pop(0)
        return LabState((("R1", DeviceState(ID, self.current, None)),), (("PC1", "PC-PT", "S3"),), ())

    # Save points: the fake ".pkt" is just the current R1 config.
    active = ""

    def save_to_bytes(self):
        return ("PKT\n" + self.current).encode()

    def active_file(self):
        return self.active

    def open_file(self, path):
        self.current = Path(path).read_bytes().decode().split("\n", 1)[1]
        self.texts = []
        self.active = path
        return path

    def device(self, name):
        lab = self

        class Dev:
            def read_state(self):
                return DeviceState(ID, lab.current, None)

            def apply(self, commands):
                lab.typed += commands
                lab.current = R1                  # the restore's effect on this scripted device
                return [CommandResult(c, 0) for _, c in commands]
        return Dev()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "state"))
    monkeypatch.setattr("time.sleep", lambda s: None)


def use(monkeypatch, lab):
    monkeypatch.setattr(cli, "_connect_lab", lambda: (lab, lambda: None))
    return lab


def test_start_explains_and_records_a_change(monkeypatch, capsys):
    use(monkeypatch, FakeLab([R1, R1, SHUT]))
    assert cli.main(["start", "--max-polls", "3"]) == 0
    out = capsys.readouterr().out
    assert "Watching 2 devices" in out and "PC1 and the cabling are covered by save points" in out
    assert "R1: interface GigabitEthernet0/1: shutdown" in out


def test_history_numbers_changes_newest_first(monkeypatch, capsys):
    use(monkeypatch, FakeLab([R1, SHUT]))
    cli.main(["start", "--max-polls", "2"])
    capsys.readouterr()
    use(monkeypatch, FakeLab([SHUT]))
    cli.main(["history"])
    out = capsys.readouterr().out
    assert re.search(r"R1: interface GigabitEthernet0/1: shutdown   \[undo \d+\]", out)


def test_undo_restores_checks_and_is_recorded(monkeypatch, capsys):
    use(monkeypatch, FakeLab([R1, SHUT]))
    cli.main(["start", "--max-polls", "2"])
    capsys.readouterr()
    lab = use(monkeypatch, FakeLab([SHUT, SHUT, SHUT, SHUT]))
    assert cli.main(["undo", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "Undo one change: only R1 is touched." in out
    assert "R1 is back to how it was just before" in out and "(checked)" in out
    assert ("", "no shutdown") in lab.typed
    use(monkeypatch, FakeLab([R1]))
    cli.main(["history"])
    hist = capsys.readouterr().out
    assert "[undone]" in hist and re.search(r"undid change \d+ \(checked\)", hist)


def test_undo_asks_and_never_types_without_yes_off_a_terminal(monkeypatch, capsys):
    use(monkeypatch, FakeLab([R1, SHUT]))
    cli.main(["start", "--max-polls", "2"])
    lab = use(monkeypatch, FakeLab([SHUT, SHUT]))
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["undo"]) == codes.NEEDS_CONFIRM          # 0.3: exit codes per codes.py
    assert lab.typed == []


def test_nothing_to_undo_is_plain(monkeypatch, capsys):
    use(monkeypatch, FakeLab([R1]))
    cli.main(["start", "--max-polls", "1"])
    capsys.readouterr()
    use(monkeypatch, FakeLab([R1]))
    assert cli.main(["undo"]) == codes.NOTHING                # 0.3: exit codes per codes.py
    assert capsys.readouterr().out.strip() == "Nothing to undo."


def test_paste_mode_history_still_works(tmp_path, capsys):
    p = tmp_path / "r1.txt"
    p.write_text(R1)
    cli.main(["snapshot", str(p), "--device", "R1"])
    capsys.readouterr()
    assert cli.main(["history", "--device", "R1"]) == 0
    assert "imported" in capsys.readouterr().out


# --- save points and rewind ---------------------------------------------------------

def test_start_takes_a_save_point_and_history_shows_it(monkeypatch, capsys):
    use(monkeypatch, FakeLab([R1, R1]))
    cli.main(["start", "--max-polls", "2"])
    assert "Save point taken." in capsys.readouterr().out
    use(monkeypatch, FakeLab([R1]))
    cli.main(["history"])
    assert "save point: whole lab (at start)" in capsys.readouterr().out


def test_rewind_lists_then_restores_a_copy_and_checks_it(monkeypatch, capsys, tmp_path):
    lab = FakeLab([R1, R1, SHUT])
    lab.active = str(tmp_path / "My Lab.pkt")
    use(monkeypatch, lab)
    cli.main(["start", "--max-polls", "3"])            # save point at start (R1 good), then R1 breaks
    capsys.readouterr()
    assert cli.main(["rewind"]) == 0
    listing = capsys.readouterr().out
    assert "Save points (newest first):" in listing and "(at start)" in listing
    lab.texts = [SHUT]
    newest = listing.strip().splitlines()[-1].split("ciscopktrewind rewind ")[1].split()[0]   # its exact handle
    assert cli.main(["rewind", newest, "--yes"]) == 0
    out = capsys.readouterr().out
    assert "These 1 later change(s) will also go" in out and "(checked)" in out
    assert "your original file is untouched" in out
    assert any(p.name.startswith("My Lab (rewound to ") for p in tmp_path.iterdir())
    assert lab.current == R1
    assert not (tmp_path / "My Lab.pkt").exists()                      # never written by us


def test_rewind_refuses_a_tampered_save_point(monkeypatch, capsys, tmp_path):
    lab = use(monkeypatch, FakeLab([R1, R1]))
    lab.active = str(tmp_path / "My Lab.pkt")
    cli.main(["start", "--max-polls", "1"])
    store_root = tmp_path / "state"
    pkt = next(store_root.rglob("checkpoints/*.pkt"))
    pkt.write_bytes(b"tampered")
    assert cli.main(["rewind", pkt.stem, "--yes"]) == 1              # its exact name: never ambiguous
    assert "fingerprint" in capsys.readouterr().err


def test_save_command(monkeypatch, capsys):
    use(monkeypatch, FakeLab([R1, R1]))
    assert cli.main(["save"]) == 0
    assert "Saved the whole lab at" in capsys.readouterr().out


class ConsoleLab(FakeLab):
    """FakeLab whose R1 console shows what the scripted student typed."""

    def __init__(self, texts, typed):
        super().__init__(texts)
        self.script, self.console, self.asked = list(typed), "R1#\n", []

    def read_lab(self, console=False, startup=()):
        from ciscopktrewind.transports import ConsoleRead
        self.asked.append(console)
        st = super().read_lab()
        if self.script:
            self.console += self.script.pop(0)
        con = ConsoleRead(self.console + "R1#" if console else "", "R1#", 1000, None)
        return LabState(st.devices, st.others, st.links, (("R1", con),))


TYPED = ["", "", "R1#conf t\nR1(config)#interface GigabitEthernet0/1\nR1(config-if)#shutdown\n"
         "R1(config-if)#descriptoin x\n  ^\n% Invalid input detected at '^' marker.\n"
         "R1(config-if)#do ena secret hunter2\n"]


def test_start_names_typed_commands_and_log_shows_them(monkeypatch, capsys):
    use(monkeypatch, ConsoleLab([R1, R1, SHUT], TYPED))
    assert cli.main(["start", "--max-polls", "3"]) == 0
    out = capsys.readouterr().out
    assert 'R1: interface GigabitEthernet0/1: shutdown (you typed "interface GigabitEthernet0/1", "shutdown"' in out
    assert "ciscopktrewind log" in out
    cli.main(["log"])
    log = capsys.readouterr().out
    assert "R1: R1(config-if)#shutdown" in log and "% Invalid input" in log
    assert "hunter2" not in log and "R1(config-if)#do ena secret <redacted>" in log
    cli.main(["history"])
    assert "(you typed" in capsys.readouterr().out


def test_no_log_reads_no_console(monkeypatch, capsys):
    lab = use(monkeypatch, ConsoleLab([R1, R1, SHUT], TYPED))
    assert cli.main(["start", "--max-polls", "3", "--no-log"]) == 0
    assert set(lab.asked) == {False}
    out = capsys.readouterr().out
    assert "you typed" not in out and "ciscopktrewind log" not in out
    cli.main(["log"])
    assert "Nothing typed yet" in capsys.readouterr().out
