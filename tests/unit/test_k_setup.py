"""setup and status (0.3): every system touch faked."""

import errno
import subprocess
import sys
from pathlib import Path

import pytest

from ciscopktrewind import pt_setup
from ciscopktrewind.pt_setup import EXTENSION, PTInstall, find_packet_tracer, setup, status_report

GOOD = b"pretend .pts bytes"


@pytest.fixture(autouse=True)
def pinned(monkeypatch):
    monkeypatch.setitem(EXTENSION, "sha256", pt_setup.sha256(GOOD))


def pt(tmp_path, version, ext=None, translocated=False):
    d = tmp_path / f"PT {version}" / "extensions"
    if ext is not None:
        (d / "MCPControlCenter").mkdir(parents=True)
        (d / "MCPControlCenter" / "MCPControlCenter.pts").write_bytes(ext)
    return PTInstall(version, d, d.parent, translocated)


def go(installs, *, answers=None, **kw):
    lines, asked = [], []
    answers = list(answers) if answers is not None else None

    def ask(q):
        asked.append(q)
        return answers.pop(0) if answers else answers is None

    kw.setdefault("fetch", lambda url: GOOD)
    code = setup(out=lines.append, ask=ask, find=lambda: installs, **kw)
    return code, "\n".join(lines), asked


# --- finding Packet Tracer -------------------------------------------------------------

def test_macos_searches_both_application_folders_and_renamed_bundles(tmp_path):
    system, user = tmp_path / "Applications", tmp_path / "home" / "Applications"
    (system / "Cisco Packet Tracer 9.0.0" / "Cisco Packet Tracer 9.0.app" / "Contents").mkdir(parents=True)
    (user / "Cisco Packet Tracer 8.2.app" / "Contents").mkdir(parents=True)      # a bundle straight in the folder
    (user / "Cisco Packet Tracer.app" / "Contents").mkdir(parents=True)          # renamed: no version in the name
    found = find_packet_tracer("darwin", [system, user])
    assert [f.version for f in found] == ["9.0.0", "8.2", "unknown"]
    assert found[1].extensions_dir == user / "Cisco Packet Tracer 8.2.app" / "Contents" / "extensions"


def test_macos_running_copy_is_found_and_translocation_is_flagged(tmp_path):
    app = tmp_path / "private" / "var" / "folders" / "AppTranslocation" / "ABC" / "d" / "Cisco Packet Tracer 9.0.app"
    found = find_packet_tracer("darwin", [tmp_path / "none"], running=[app])
    assert len(found) == 1 and found[0].translocated and found[0].version == "9.0"


def test_the_running_copy_is_not_listed_twice(tmp_path):
    app = tmp_path / "Cisco Packet Tracer 9.0.0" / "Cisco Packet Tracer 9.0.app"
    (app / "Contents").mkdir(parents=True)
    found = find_packet_tracer("darwin", [tmp_path], running=[app])
    assert len(found) == 1 and found[0].version == "9.0.0"


def test_windows_searches_both_program_files(tmp_path):
    pf, x86 = tmp_path / "Program Files", tmp_path / "Program Files (x86)"
    (pf / "Cisco Packet Tracer 9.0.0").mkdir(parents=True)
    (x86 / "Cisco Packet Tracer 8.2.2").mkdir(parents=True)
    found = find_packet_tracer("win32", [pf, x86], running=[tmp_path / "D" / "Cisco Packet Tracer 9.1.0"])
    assert [f.version for f in found] == ["9.1.0", "9.0.0", "8.2.2"]


def test_windows_default_roots_include_x86():
    roots = pt_setup.default_roots("win32", {"ProgramFiles": r"C:\Program Files",
                                             "ProgramFiles(x86)": r"C:\Program Files (x86)"})
    assert [str(r) for r in roots][:2] == [r"C:\Program Files", r"C:\Program Files (x86)"]


def test_linux_roots(tmp_path):
    (tmp_path / "pt").mkdir()
    found = find_packet_tracer("linux", [tmp_path / "pt", tmp_path / "packettracer"])
    assert [f.extensions_dir for f in found] == [tmp_path / "pt" / "extensions"]
    roots = [p.as_posix() for p in pt_setup.default_roots("linux")]      # on Windows str() gives \opt\pt
    assert set(roots) >= {"/opt/pt", "/opt/packettracer"}
    assert any(r.endswith("/pt") and "opt" not in r for r in roots)


class Proc:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout = rc, out


@pytest.mark.parametrize("platform, replies, expected", [
    ("darwin", {"pgrep": [Proc(0)]}, True),
    ("darwin", {"pgrep": [Proc(1), Proc(1)]}, False),
    ("linux", {"pgrep": [Proc(1), Proc(0)]}, True),          # an older PacketTracer7
    ("darwin", {"pgrep": [Proc(3), Proc(3)]}, None),
    ("win32", {"tasklist": [Proc(0, "PacketTracer.exe   1234 Console  1  300,000 K\n")]}, True),
    ("win32", {"tasklist": [Proc(0, "INFO: No tasks are running which match the specified criteria.\n")]}, False),
])
def test_pt_running(platform, replies, expected):
    def run(args, **kw):
        return replies[args[0]].pop(0)
    assert pt_setup.pt_running(platform, run) is expected


def test_pt_running_without_pgrep_is_unknown():
    def run(args, **kw):
        raise FileNotFoundError(args[0])
    assert pt_setup.pt_running("darwin", run) is None
    def slow(args, **kw):
        raise subprocess.TimeoutExpired(args, 10)
    assert pt_setup.pt_running("win32", slow) is None


def test_running_app_paths():
    ps = ("/usr/sbin/cfprefsd\n"
          "/Applications/Cisco Packet Tracer 9.0.0/Cisco Packet Tracer 9.0.app/Contents/MacOS/PacketTracer\n"
          "/Applications/Cisco Packet Tracer 9.0.0/Cisco Packet Tracer 9.0.app/Contents/Frameworks/"
          "QtWebEngineCore.framework/Helpers/QtWebEngineProcess.app/Contents/MacOS/QtWebEngineProcess\n")
    got = pt_setup.running_app_paths("darwin", lambda args, **kw: Proc(0, ps))
    assert got == [Path("/Applications/Cisco Packet Tracer 9.0.0/Cisco Packet Tracer 9.0.app")]

    def win(args, **kw):
        if args[0] == "tasklist":
            return Proc(0, "PacketTracer.exe 1 Console")
        return Proc(0, "D:\\Apps\\Cisco Packet Tracer 9.0.0\\bin\\PacketTracer.exe\r\n")
    got = pt_setup.running_app_paths("win32", win)
    assert [p.name for p in got] == ["Cisco Packet Tracer 9.0.0"]


# --- several versions -------------------------------------------------------------------

def test_several_versions_uses_the_newest_with_the_extension_and_offers_the_others(tmp_path):
    new, old = pt(tmp_path, "9.1.0"), pt(tmp_path, "9.0.0", GOOD)
    code, out, asked = go([new, old], answers=[False], connect=lambda: ["R1"])
    assert "Packet Tracer 9.1.0" in out and "no extension" in out and "has the extension (tested build)" in out
    assert "Using Packet Tracer 9.0.0 (the newest with the extension)." in out
    assert "was Packet Tracer updated?" in asked[0] and "Install it there too?" in asked[0]
    assert "Left Packet Tracer 9.1.0 as it is. To add it later, run: ciscopktrewind setup" in out
    assert code == 0 and "Connected" in out


def test_pt_updated_install_into_the_new_folder_then_stop_with_steps(tmp_path):
    new, old = pt(tmp_path, "9.1.0"), pt(tmp_path, "9.0.0", GOOD)
    connected = []
    code, out, _ = go([new, old], connect=lambda: connected.append(1) or ["R1"])
    assert (new.extensions_dir / "MCPControlCenter" / "MCPControlCenter.pts").read_bytes() == GOOD
    assert "Installed into Packet Tracer 9.1.0." in out
    assert out.rstrip().endswith(pt_setup.NEXT_STEPS)
    assert code == 0 and connected == []                 # stops: no failed connect after installing


def test_status_says_pt_was_updated(tmp_path):
    new, old = pt(tmp_path, "9.1.0"), pt(tmp_path, "9.0.0", GOOD)
    lines, data = status_report(installs=[new, old], info=INFO)
    assert any("Packet Tracer 9.1.0 doesn't have the extension yet" in ln and "ciscopktrewind setup" in ln
               for ln in lines)
    assert data["pt_updated"] == "9.1.0" and data["using"] == "9.0.0"
    assert [p["extension"] for p in data["packet_tracer"]] == ["missing", "pinned"]


def test_choose_prefers_pinned_then_any_build_then_newest(tmp_path):
    a, b, c = pt(tmp_path, "9.2"), pt(tmp_path, "9.1", b"other build"), pt(tmp_path, "9.0", GOOD)
    assert pt_setup.choose([a, b, c]) is c
    assert pt_setup.choose([a, b]) is b
    assert pt_setup.choose([a]) is a and pt_setup.choose([]) is None


# --- installing ----------------------------------------------------------------------------

def test_file_option_installs_a_downloaded_copy_after_the_check(tmp_path):
    target = pt(tmp_path, "9.0.0")
    f = tmp_path / "MCP-Control-Center.pts"
    f.write_bytes(GOOD)

    def no_network(url):
        raise AssertionError("must not download with --file")
    code, out, asked = go([target], fetch=no_network, file=f)
    assert code == 0 and "Installed into Packet Tracer 9.0.0." in out and asked == ["Install it now?"]


def test_file_option_refuses_a_wrong_file(tmp_path):
    target = pt(tmp_path, "9.0.0")
    f = tmp_path / "x.pts"
    f.write_bytes(b"something else")
    code, out, _ = go([target], file=f)
    assert code == 1 and "That file doesn't match the expected fingerprint, so it was NOT installed." in out
    assert EXTENSION["url"] in out and not target.extensions_dir.exists()


def test_file_option_missing_file(tmp_path):
    code, out, _ = go([pt(tmp_path, "9.0.0")], file=tmp_path / "nope.pts")
    assert code == 1 and "Couldn't read" in out and "setup --file" in out


def test_download_failure_prints_the_url_and_the_file_command(tmp_path):
    def offline(url):
        raise OSError("certificate verify failed")
    code, out, _ = go([pt(tmp_path, "9.0.0")], fetch=offline)
    assert code == 1
    assert "Couldn't download the extension (certificate verify failed)." in out
    assert EXTENSION["url"] in out and 'ciscopktrewind setup --file "<the downloaded file>"' in out


def test_macos_app_management_is_named_and_falls_back_to_three_clicks(tmp_path):
    def blocked(target, data):
        raise PermissionError(errno.EPERM, "Operation not permitted")
    code, out, _ = go([pt(tmp_path, "9.0.0")], write=blocked, platform="darwin", downloads=tmp_path / "dl")
    assert code == 1
    assert "macOS blocked writing into the Packet Tracer app (Privacy & Security > App Management)" in out
    assert "Configure PT Script Modules" in out and (tmp_path / "dl" / "MCPControlCenter.pts").read_bytes() == GOOD


def test_windows_program_files_needs_admin_and_never_elevates(tmp_path):
    def denied(target, data):
        raise PermissionError(errno.EACCES, "Access is denied")
    code, out, _ = go([pt(tmp_path, "9.0.0")], write=denied, platform="win32", downloads=tmp_path / "dl")
    assert code == 1 and "needs admin rights" in out and "App Management" not in out
    assert "Configure PT Script Modules" in out


def test_translocated_copy_is_never_written(tmp_path):
    writes = []
    code, out, _ = go([pt(tmp_path, "9.0", translocated=True)], write=lambda t, d: writes.append(t),
                      platform="darwin", downloads=tmp_path / "dl")
    assert writes == [] and code == 1
    assert "temporary read-only copy" in out and "Applications folder" in out and "ciscopktrewind setup" in out


# --- connecting: staged diagnosis ------------------------------------------------------------

def test_connect_failure_uses_the_staged_diagnosis_with_pt_running(tmp_path):
    seen = []

    def connect():
        raise RuntimeError("timed out")
    code, out, _ = go([pt(tmp_path, "9.0.0", GOOD)], connect=connect, running=lambda: False,
                      diagnose=lambda r: seen.append(r) or "Packet Tracer isn't running. Open it, then choose "
                      "Extensions > MCP BUILDER.")
    assert code == 1 and seen == [False]
    assert "Not connected yet. Packet Tracer isn't running." in out and "Then run: ciscopktrewind setup" in out


def test_connect_failure_but_diagnosis_says_connected(tmp_path):
    from ciscopktrewind.transports import pt_bridge

    def connect():
        raise RuntimeError("slow")
    code, out, _ = go([pt(tmp_path, "9.0.0", GOOD)], connect=connect, diagnose=lambda r: pt_bridge.DIAG_OK)
    assert "It connected just now. Run: ciscopktrewind setup" in out


# --- status --------------------------------------------------------------------------------

INFO = {"platform": "darwin", "release": "15.7", "machine": "x86_64",
        "executable": "/Users/s/.local/pipx/venvs/ciscopktrewind/bin/python", "python": [3, 13, 7], "base": []}


def test_status_shows_interpreter_version_and_architecture(tmp_path):
    lines, data = status_report(installs=[pt(tmp_path, "9.0.0", GOOD)], info=INFO, version="9.9.9")
    text = "\n".join(lines)
    assert lines[0] == "ciscopktrewind 9.9.9. Versions on this computer:"
    assert "System: macOS 15.7 on x86_64" in text
    assert "Python: 3.13 (tested)" in text
    assert "Python program: /Users/s/.local/pipx/venvs/ciscopktrewind/bin/python (x86_64) (tested)" in text
    assert "Packet Tracer link: built in (tested)" in text and "packet-tracer-mcp" not in text
    assert data["problems"] == 0 and data["connected"] is None and data["system"]["machine"] == "x86_64"


def test_status_connected_and_not(tmp_path):
    inst = [pt(tmp_path, "9.0.0", GOOD)]
    lines, data = status_report(installs=inst, info=INFO, connect=lambda: ["R1", "PC1"])
    assert lines[-1] == "Connected: yes. Lab devices: R1, PC1." and data["devices"] == ["R1", "PC1"]

    def down():
        raise RuntimeError("no")
    lines, data = status_report(installs=inst, info=INFO, connect=down, running=lambda: True,
                                diagnose=lambda r: "The MCP Control Center window was closed.")
    assert lines[-1].startswith("Connected: no. The MCP Control Center window was closed.")
    assert data["connected"] is False and "window was closed" in data["diagnosis"]


def test_status_refuses_store_python(tmp_path):
    info = dict(INFO, platform="win32", release="11", machine="AMD64",
                executable=r"C:\Users\s\pipx\venvs\ciscopktrewind\Scripts\python.exe",
                base=[r"C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.12_3.12.2032.0_x64__qbz5n2kfra8p0"])
    lines, data = status_report(installs=[], info=info)
    text = "\n".join(lines)
    assert "FIX Python program" in text and "Install Python from python.org, then reinstall" in text
    assert "Windows 11 on AMD64 (tested in CI)" in text
    assert data["problems"] >= 2                         # Store Python, and no Packet Tracer


# --- repair when the folder itself can't be written ---------------------------------------

def test_repair_with_other_build_in_unwritable_folder_takes_the_manual_path(tmp_path, monkeypatch):
    import os, stat
    p = pt(tmp_path, "9.0", ext=b"other")
    d = p.extensions_dir / "MCPControlCenter"
    if os.name == "nt":
        # chmod only sets the read-only attribute on Windows, which doesn't stop creating files in a
        # folder; Program Files refuses through its ACL with EACCES, so refuse the same way here
        real = Path.write_bytes

        def acl(self, data):
            if self.parent == d:
                raise PermissionError(errno.EACCES, "Access is denied", str(self))
            return real(self, data)
        monkeypatch.setattr(Path, "write_bytes", acl)
        plat, err = "win32", errno.EACCES
    else:
        os.chmod(d, stat.S_IRUSR | stat.S_IXUSR)
        plat, err = "darwin", errno.EPERM
    try:
        def blocked(t, data):
            raise OSError(err, "Operation not permitted")
        code, text, _ = go([p], assume_yes=True, repair=True, write=blocked, platform=plat,
                           connect=lambda: (_ for _ in ()).throw(RuntimeError("no")), downloads=tmp_path / "dl")
    finally:
        if os.name != "nt":
            os.chmod(d, 0o755)
    assert code == 1
    assert "Configure PT Script Modules" in text and "needs admin rights" in text
    assert (tmp_path / "dl" / "MCPControlCenter.pts").read_bytes() == GOOD
    assert (d / "MCPControlCenter.pts").read_bytes() == b"other"
    assert "Not connected yet" not in text


def test_store_python_is_refused_by_commands_that_need_packet_tracer(monkeypatch, capsys):
    from ciscopktrewind import cli
    monkeypatch.setattr(sys, "executable", r"C:\Users\s\AppData\Local\Microsoft\WindowsApps\python.exe")
    for argv in (["start"], ["undo"], ["log"]):
        assert cli.main(argv) == 2
        err = capsys.readouterr().err
        assert "python.org" in err and "reinstall" in err
    assert cli.main(["--json", "start"]) == 2
    assert "python.org" in capsys.readouterr().out
