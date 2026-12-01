from pathlib import Path

import pytest

from ciscopktrewind.cli import main

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()


@pytest.fixture(autouse=True)
def store_home(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "state"))


def save(tmp_path, text, name="good.txt"):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def snapshot_id(capsys, tmp_path, text=R1):
    assert main(["snapshot", save(tmp_path, text), "--device", "R1"]) == 0
    return capsys.readouterr().out.split()[1]


def test_snapshot_then_history(tmp_path, capsys):
    sid = snapshot_id(capsys, tmp_path)
    assert main(["history", "--device", "R1"]) == 0
    out = capsys.readouterr().out
    assert sid in out and "imported" in out


def test_same_state_twice_is_noted(tmp_path, capsys):
    snapshot_id(capsys, tmp_path)
    main(["snapshot", save(tmp_path, R1), "--device", "R1"])
    assert "same state as before" in capsys.readouterr().out


def test_show_hides_secrets_unless_asked(tmp_path, capsys):
    sid = snapshot_id(capsys, tmp_path)
    main(["show", sid, "--device", "R1"])
    assert "0822455D0A16" not in capsys.readouterr().out
    main(["show", sid, "--device", "R1", "--show-secrets"])
    assert "0822455D0A16" in capsys.readouterr().out


def test_plan_gives_paste_ready_commands(tmp_path, capsys):
    sid = snapshot_id(capsys, tmp_path)
    broken = R1.replace("interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1\n shutdown\n", 1)
    assert main(["plan", save(tmp_path, broken, "now.txt"), "--to", sid, "--device", "R1"]) == 0
    assert capsys.readouterr().out == "configure terminal\ninterface GigabitEthernet0/1\n no shutdown\n exit\nend\n"


def test_plan_warns_about_held_back_secrets(tmp_path, capsys):
    sid = snapshot_id(capsys, tmp_path)
    broken = R1.replace(" password 7 0822455D0A16", " password 7 0822404F1A0A")
    main(["plan", save(tmp_path, broken, "now.txt"), "--to", sid, "--device", "R1"])
    out = capsys.readouterr()
    assert "0822455D0A16" not in out.out and "--show-secrets" in out.err


def test_diff_lists_changes_readably(tmp_path, capsys):
    sid = snapshot_id(capsys, tmp_path)
    broken = R1.replace("access-list 101 deny tcp any any eq telnet\n", "", 1)
    main(["diff", save(tmp_path, broken, "now.txt"), "--to", sid, "--device", "R1"])
    out = capsys.readouterr().out
    assert "remove no access-list 101" in out and "rebuild ordered ACL" in out


def test_nothing_to_do(tmp_path, capsys):
    sid = snapshot_id(capsys, tmp_path)
    main(["plan", save(tmp_path, R1, "now.txt"), "--to", sid, "--device", "R1"])
    assert "nothing to do" in capsys.readouterr().out


def test_errors_are_one_line_and_exit_1(tmp_path, capsys):
    assert main(["show", "nothex", "--device", "R1"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("ciscopktrewind: error:") and err.count("\n") == 1
    assert main(["plan", str(tmp_path / "missing.txt"), "--to", "abcdef", "--device", "R1"]) == 1


def test_devices_are_separate(tmp_path, capsys):
    snapshot_id(capsys, tmp_path)
    main(["history", "--device", "SW1"])
    assert "no snapshots" in capsys.readouterr().out


def test_version_flag_prints_the_installed_version(capsys):
    from ciscopktrewind import __version__
    from ciscopktrewind.cli import main
    for flag in ("--version", "-V"):
        with pytest.raises(SystemExit) as e:
            main([flag])
        assert e.value.code == 0
        assert capsys.readouterr().out.strip() == f"ciscopktrewind {__version__}"
