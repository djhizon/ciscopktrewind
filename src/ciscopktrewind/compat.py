"""Is this computer's mix of versions one we know works? Plain-words verdicts.

Checked: Python, Packet Tracer, the MCP Control Center extension inside Packet
Tracer, and the packet-tracer-mcp package that talks to it. Each gets "tested",
"should work" or "won't work", and a command that fixes it. Update TESTED whenever
a proof run passes on a new version (proof/run_pt.py, run_v01.py, run_v02.py).
Pure: everything it looks at is passed in, so it's tested offline.
"""

from __future__ import annotations

from dataclasses import dataclass

TESTED = {
    "python": ((3, 11), (3, 12), (3, 13), (3, 14)),   # CI on Linux, macOS, Windows
    "packet_tracer": ("9.0.0",),               # proof runs (macOS)
    "packet_tracer_min": (8, 2),               # the extension's own minimum (its README)
    "bridge": "0.12",                          # packet-tracer-mcp, pinned in pyproject
}
INSTALL = 'pipx install --force "ciscopktrewind[pt] @ git+https://github.com/djhizon/ciscopktrewind"'


@dataclass(frozen=True)
class Finding:
    part: str
    found: str
    verdict: str                 # "tested", "should work", "won't work"
    fix: str = ""


def _nums(version: str) -> tuple[int, ...]:
    out = []
    for p in version.split("."):
        if not p.isdigit():
            break
        out.append(int(p))
    return tuple(out)


def check_python(version: tuple[int, int]) -> Finding:
    found = f"{version[0]}.{version[1]}"
    if version in TESTED["python"]:
        return Finding("Python", found, "tested")
    if version > TESTED["python"][-1]:
        return Finding("Python", found, "should work", "newer than the tested 3.11-3.14; "
                       "if something breaks, install Python 3.14 and reinstall")
    return Finding("Python", found, "won't work", "install Python 3.11 or newer from python.org, then reinstall")


def check_packet_tracer(version: str | None) -> Finding:
    if version is None:
        return Finding("Packet Tracer", "not found", "won't work",
                       "get it free from https://www.netacad.com/resources/lab-downloads")
    n = _nums(version)
    if not n:
        return Finding("Packet Tracer", version, "should work", "couldn't read its version")
    if version in TESTED["packet_tracer"]:
        return Finding("Packet Tracer", version, "tested")
    if n[:2] < TESTED["packet_tracer_min"]:
        return Finding("Packet Tracer", version, "won't work", "update to Packet Tracer 8.2 or newer (9.0 is tested)")
    return Finding("Packet Tracer", version, "should work", "not tested with this version yet (9.0.0 is)")


def check_extension(state: str, pinned: str) -> Finding:
    """state: "pinned" (the tested build), "other" (a different build) or "missing"."""
    if state == "pinned":
        return Finding("PT extension", f"MCP Control Center {pinned}", "tested")
    if state == "other":
        return Finding("PT extension", "MCP Control Center, a different build", "won't work",
                       f"put back the tested one ({pinned}): ciscopktrewind setup --repair")
    return Finding("PT extension", "not installed", "won't work", "ciscopktrewind setup")


def check_bridge(version: str | None) -> Finding:
    if version is None:
        return Finding("Packet Tracer link", "not installed", "won't work", INSTALL)
    if version == TESTED["bridge"] or version.startswith(TESTED["bridge"] + "."):
        return Finding("Packet Tracer link", f"packet-tracer-mcp {version}", "tested")
    return Finding("Packet Tracer link", f"packet-tracer-mcp {version}", "won't work",
                   f"it must be {TESTED['bridge']}.x: {INSTALL}")


def report(findings: list[Finding], only_problems: bool = False) -> list[str]:
    mark = {"tested": "ok  ", "should work": "?   ", "won't work": "FIX "}
    lines = []
    for f in findings:
        if only_problems and f.verdict == "tested":
            continue
        lines.append(f"  {mark[f.verdict]}{f.part}: {f.found} ({f.verdict})")
        if f.fix:
            lines.append(f"        -> {f.fix}")
    return lines
