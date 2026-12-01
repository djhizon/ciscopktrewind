"""Version verdicts: what a student sees for each mix of versions."""

import pytest

from ciscopktrewind import compat


@pytest.mark.parametrize("v, verdict", [((3, 11), "tested"), ((3, 13), "tested"), ((3, 14), "tested"), ((3, 15), "should work"),
                                        ((3, 10), "won't work")])
def test_python(v, verdict):
    assert compat.check_python(v).verdict == verdict


@pytest.mark.parametrize("v, verdict", [("9.0.0", "tested"), ("9.0.1", "should work"), ("9.1", "should work"),
                                        ("8.2.2", "should work"), ("8.1.1", "won't work"), ("7.3", "won't work"),
                                        (None, "won't work"), ("unknown", "should work")])
def test_packet_tracer(v, verdict):
    f = compat.check_packet_tracer(v)
    assert f.verdict == verdict
    assert f.fix or verdict == "tested"


@pytest.mark.parametrize("state, verdict, fix", [("pinned", "tested", ""), ("other", "won't work", "setup --repair"),
                                                 ("missing", "won't work", "ciscopktrewind setup")])
def test_extension(state, verdict, fix):
    f = compat.check_extension(state, "v0.12.0")
    assert f.verdict == verdict and fix in f.fix


@pytest.mark.parametrize("v, verdict", [("0.12.0", "tested"), ("0.12.3", "tested"), ("0.13.0", "won't work"),
                                        ("0.120.0", "won't work"), (None, "won't work")])
def test_bridge(v, verdict):
    assert compat.check_bridge(v).verdict == verdict


def test_report_marks_and_fixes():
    lines = compat.report([compat.check_python((3, 13)), compat.check_extension("other", "v0.12.0")])
    assert lines[0] == "  ok  Python: 3.13 (tested)"
    assert lines[1].startswith("  FIX PT extension") and "setup --repair" in lines[2]
    assert compat.report([compat.check_python((3, 13))], only_problems=True) == []


def test_tested_table_matches_the_pins():
    import tomllib
    from pathlib import Path
    from ciscopktrewind.pt_setup import EXTENSION
    py = tomllib.loads((Path(__file__).resolve().parents[2] / "pyproject.toml").read_text())
    pin = next(d for d in py["project"]["optional-dependencies"]["pt"] if d.startswith("packet-tracer-mcp"))
    assert f">={compat.TESTED['bridge']}," in pin and EXTENSION["version"].lstrip("v").startswith(compat.TESTED["bridge"])
