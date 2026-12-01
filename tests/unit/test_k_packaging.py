"""Packaging, version single source, the Tested-with table and CI (package K)."""

import ast
import re
import tomllib
from pathlib import Path

import pytest

import ciscopktrewind
from ciscopktrewind import compat
from ciscopktrewind.pt_setup import EXTENSION

ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
WORKFLOWS = ROOT / ".github" / "workflows"


# --- pyproject --------------------------------------------------------------------------

def test_no_runtime_dependencies_and_pt_is_an_empty_alias():
    project = PYPROJECT["project"]
    assert project["dependencies"] == []
    assert project["optional-dependencies"]["pt"] == []


def test_dev_extra_has_the_test_tools_and_the_interop_package():
    dev = " ".join(PYPROJECT["project"]["optional-dependencies"]["dev"])
    for name in ("pytest", "hypothesis", "pyflakes", "packet-tracer-mcp"):
        assert name in dev


def test_setuptools_new_enough_for_the_license_string():
    req = PYPROJECT["build-system"]["requires"]
    m = re.fullmatch(r"setuptools>=(\d+)(?:\.\d+)*", req[0])
    assert m and int(m.group(1)) >= 77
    assert PYPROJECT["project"]["license"] == "MIT"


def test_version_is_single_sourced():
    project = PYPROJECT["project"]
    assert "version" not in project and "version" in project["dynamic"]
    assert PYPROJECT["tool"]["setuptools"]["dynamic"]["version"] == {"attr": "ciscopktrewind.__version__"}
    # release.yml reads it with ast (no import): the same value as the import gives
    tree = ast.parse((ROOT / "src" / "ciscopktrewind" / "__init__.py").read_text(encoding="utf-8"))
    literal = next(n.value.value for n in tree.body if isinstance(n, ast.Assign) and n.targets[0].id == "__version__")
    assert literal == ciscopktrewind.__version__
    assert re.fullmatch(r"\d+\.\d+\.\d+", ciscopktrewind.__version__)


# --- README "Tested with" ---------------------------------------------------------------

def _tested_table() -> dict[str, list[str]]:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    section = text.split("## Tested with", 1)[1].split("\n## ", 1)[0]
    rows = {}
    for line in section.splitlines():
        if not line.startswith("|") or set(line.replace("|", "").strip()) <= {"-", " "}:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and cells[0]:
            rows[cells[0]] = cells[1:]
    return rows


def test_readme_python_row_matches_compat():
    tested, newer, old = _tested_table()["Python"]
    first, last = compat.TESTED["python"][0], compat.TESTED["python"][-1]
    assert tested == f"{first[0]}.{first[1]} to {last[0]}.{last[1]}"
    assert newer == "newer"
    assert old == f"{first[0]}.{first[1] - 1} or older"
    for v, verdict in ((first, "tested"), (last, "tested"), ((last[0], last[1] + 1), "should work"),
                       ((first[0], first[1] - 1), "won't work")):
        assert compat.check_python(v).verdict == verdict


def test_readme_packet_tracer_row_matches_compat():
    tested, should, wont = _tested_table()["Packet Tracer"]
    for v in compat.TESTED["packet_tracer"]:
        assert v in tested
    lo = ".".join(map(str, compat.TESTED["packet_tracer_min"]))
    assert should.startswith(f"{lo} and newer") and wont == f"before {lo}"


def test_readme_extension_row_matches_the_pin():
    row = next(v for k, v in _tested_table().items() if "extension" in k.lower())
    assert compat.TESTED["extension"] in row[0] and EXTENSION["version"] == compat.TESTED["extension"]
    assert "setup --repair" in row[2]


def test_readme_os_and_connector_rows_match_compat():
    rows = _tested_table()
    assert not any("packet-tracer-mcp" in k for k in rows)            # no longer a part to check
    assert "CI" in rows["Windows"][0] and compat.TESTED["os"]["win32"] == "tested"
    linux = rows.get("Linux")
    assert linux is not None and linux[1] and compat.TESTED["os"]["linux"] == "should work"


# --- CI -----------------------------------------------------------------------------------

def test_tests_workflow_claims_windows_and_runs_pyflakes_everywhere():
    text = (WORKFLOWS / "tests.yml").read_text(encoding="utf-8")
    assert "continue-on-error" not in text
    assert "windows-latest" in text and "ubuntu-latest" in text and "macos-latest" in text
    assert 'pip install -e ".[dev]"' in text
    assert "pyflakes src tests proof" in text
    for v in compat.TESTED["python"]:
        assert f'"{v[0]}.{v[1]}"' in text


def test_fresh_install_tries_both_spellings_and_upstream_is_informational():
    text = (WORKFLOWS / "fresh-install.yml").read_text(encoding="utf-8")
    assert 'spec="ciscopktrewind @ git+' in text and 'spec="ciscopktrewind[pt] @ git+' in text
    assert "show packet-tracer-mcp" not in text                       # not a runtime dependency any more
    upstream = text.split("  upstream:", 1)[1]
    assert "continue-on-error: true" in upstream and "::warning::" not in upstream


def test_release_checks_the_tag_against_the_single_source():
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "src/ciscopktrewind/__init__.py" in text and "__version__" in text
    assert 'test "$version" = "$tag"' in text
    assert "['project']['version']" not in text                       # pyproject no longer has it


@pytest.mark.parametrize("platform, verdict, shown", [
    ("darwin", "tested", "macOS 15.7 on arm64"),
    ("win32", "tested", "Windows 15.7 on arm64 (tested in CI)"),
    ("linux", "should work", "Linux 15.7 on arm64"),
    ("freebsd14", "should work", "freebsd14 15.7 on arm64"),
])
def test_os_rows(platform, verdict, shown):
    f = compat.check_os(platform, "15.7", "arm64")
    assert (f.part, f.found, f.verdict) == ("System", shown, verdict)
    assert f.fix or verdict == "tested"


@pytest.mark.parametrize("exe, base, verdict", [
    ("/usr/local/bin/python3", (), "tested"),
    (r"C:\Users\s\AppData\Local\Microsoft\WindowsApps\python.exe", (), "won't work"),
    (r"C:\Users\s\pipx\venvs\x\Scripts\python.exe",
     (r"C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.12_3.12.2032.0_x64__qbz5n2kfra8p0",), "won't work"),
    (r"C:\Users\s\AppData\Local\Programs\Python\Python313\python.exe", (), "tested"),
])
def test_store_python_is_refused(exe, base, verdict):
    f = compat.check_interpreter(exe, "AMD64", base)
    assert f.verdict == verdict and f.found == f"{exe} (AMD64)"
    if verdict != "tested":
        assert f.fix == "Install Python from python.org, then reinstall: pipx install --force ciscopktrewind"
