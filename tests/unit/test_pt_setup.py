"""setup with every system touch faked: no real Packet Tracer, network or files."""


import pytest

from ciscopktrewind import pt_setup
from ciscopktrewind.pt_setup import EXTENSION, PTInstall, find_packet_tracer, setup

GOOD = b"pretend .pts bytes"


REAL_PIN = dict(EXTENSION)


@pytest.fixture(autouse=True)
def pinned(monkeypatch):
    monkeypatch.setitem(EXTENSION, "sha256", pt_setup.sha256(GOOD))


def run(tmp_path, *, installed=False, answer=True, data=GOOD, writable=True, devices=("R1", "SW1"), fail_connect=None,
        repair=False, check=None):
    ext = tmp_path / "PT" / "extensions"
    if installed:
        (ext / "MCPControlCenter").mkdir(parents=True)
        (ext / "MCPControlCenter" / "MCPControlCenter.pts").write_bytes(GOOD if installed is True else installed)
    if not writable:
        ext.parent.mkdir(parents=True, exist_ok=True)
        ext.write_text("not a folder: writing into it fails")
    lines, asked = [], []

    def connect():
        if fail_connect:
            raise RuntimeError(fail_connect)
        return list(devices)

    code = setup(out=lines.append, ask=lambda q: asked.append(q) or answer,
                 find=lambda: [PTInstall("9.0.0", ext)], fetch=lambda url: data,
                 downloads=tmp_path / "Downloads", connect=connect, repair=repair, check=check)
    return code, "\n".join(lines), asked, ext


def test_already_installed_and_connected(tmp_path):
    code, out, asked, _ = run(tmp_path, installed=True)
    assert code == 0 and asked == []
    assert "Connected. Your lab has 2 devices: R1, SW1." in out and "ciscopktrewind start" in out


def test_installs_after_asking_and_checks_the_fingerprint(tmp_path):
    code, out, asked, ext = run(tmp_path)
    assert asked and "Mats2208" in out
    assert (ext / "MCPControlCenter" / "MCPControlCenter.pts").read_bytes() == GOOD
    assert "1. Quit and reopen Packet Tracer" in out and "3. Run: ciscopktrewind setup" in out
    assert code == 0 and "Connected" not in out          # stops after installing: no failed connect


def test_declining_installs_nothing(tmp_path):
    code, out, _, ext = run(tmp_path, answer=False)
    assert code == 1 and not (ext / "MCPControlCenter").exists()


def test_wrong_fingerprint_is_never_installed(tmp_path):
    code, out, _, ext = run(tmp_path, data=b"tampered")
    assert code == 1 and "NOT installed" in out and not (ext / "MCPControlCenter").exists()


def test_unwritable_folder_falls_back_to_manual_steps_without_elevating(tmp_path):
    code, out, _, _ = run(tmp_path, writable=False, fail_connect="not connected")
    assert code == 1
    assert (tmp_path / "Downloads" / "MCPControlCenter.pts").read_bytes() == GOOD
    assert "Configure PT Script Modules" in out


def test_not_connected_gives_plain_next_steps(tmp_path):
    code, out, _, _ = run(tmp_path, installed=True, fail_connect="bridge timed out")
    assert code == 1 and "MCP BUILDER" in out and "Reload token" in out


def test_no_packet_tracer(tmp_path):
    lines = []
    assert setup(out=lines.append, ask=lambda q: True, find=lambda: []) == 1
    assert "netacad.com" in "\n".join(lines)


def test_finds_packet_tracer_on_macos(tmp_path):
    app = tmp_path / "Cisco Packet Tracer 9.0.0" / "Cisco Packet Tracer 9.0.app"
    (app / "Contents").mkdir(parents=True)
    (tmp_path / "Cisco Packet Tracer 8.2.2" / "Cisco Packet Tracer 8.2.app" / "Contents").mkdir(parents=True)
    found = find_packet_tracer("darwin", [tmp_path])
    assert [f.version for f in found] == ["9.0.0", "8.2.2"]
    assert found[0].extensions_dir == app / "Contents" / "extensions"


def test_finds_packet_tracer_on_windows(tmp_path):
    (tmp_path / "Cisco Packet Tracer 9.0.0").mkdir()
    found = find_packet_tracer("win32", [tmp_path])
    assert found[0].extensions_dir == tmp_path / "Cisco Packet Tracer 9.0.0" / "extensions"


def test_the_real_pin_is_the_release_we_tested():
    # v0.12.0, hashed on 2026-12-01 from the GitHub release (HANDOFF.md). Changing
    # either value must be a deliberate, tested update.
    assert REAL_PIN["version"] == "v0.12.0"
    assert REAL_PIN["sha256"] == "d2ef03725f0c7128583a8b2a5f6a5e84c477f1ba125c28123da9a9930981f1d0"
    assert REAL_PIN["url"].endswith("/v0.12.0/MCP-Control-Center.pts")


def test_a_different_extension_build_is_replaced_only_after_asking(tmp_path):
    code, out, asked, ext = run(tmp_path, installed=b"someone else's newer build")
    assert code == 0 and "isn't the build ciscopktrewind is tested with" in asked[0]
    assert (ext / "MCPControlCenter" / "MCPControlCenter.pts").read_bytes() == GOOD


def test_a_different_build_is_kept_if_the_student_says_no(tmp_path):
    code, out, asked, ext = run(tmp_path, installed=b"newer on purpose", answer=False)
    assert "Kept yours" in out and "setup --repair" in out
    assert (ext / "MCPControlCenter" / "MCPControlCenter.pts").read_bytes() == b"newer on purpose"


def test_repair_reinstalls_even_when_present(tmp_path):
    code, out, asked, ext = run(tmp_path, installed=True, repair=True)
    assert code == 0 and asked and "Installed into Packet Tracer 9.0.0" in out


def test_version_problems_are_shown_with_their_fix(tmp_path):
    from ciscopktrewind import compat
    check = lambda installs: [compat.check_python((3, 13)),
                              compat.check_interpreter(r"C:\Users\s\AppData\Local\Microsoft\WindowsApps\python.exe")]
    code, out, asked, _ = run(tmp_path, installed=True, check=check)
    assert "Version check:" in out and "WindowsApps" in out and "(won't work)" in out
    assert "Install Python from python.org, then reinstall" in out and "pipx install --force" in out
    assert "Python: 3.13" not in out                  # rows that are fine aren't repeated


def test_findings_reads_the_installed_extension(tmp_path):
    ext = tmp_path / "ext"
    (ext / "MCPControlCenter").mkdir(parents=True)
    (ext / "MCPControlCenter" / "MCPControlCenter.pts").write_bytes(GOOD)
    info = {"platform": "darwin", "release": "15.7", "machine": "arm64", "executable": "/usr/bin/python3",
            "python": [3, 12, 1], "base": []}
    got = {f.part: f.verdict for f in pt_setup.findings([PTInstall("9.0.0", ext)], (3, 12), info)}
    assert got == {"System": "tested", "Python": "tested", "Python program": "tested", "Packet Tracer": "tested",
                   "PT extension": "tested", "Packet Tracer link": "tested"}
