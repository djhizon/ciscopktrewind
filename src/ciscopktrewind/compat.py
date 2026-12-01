"""Is this computer's mix of versions one we know works? Plain-words verdicts.

Checked: the operating system, the Python program (path, version, CPU), Packet Tracer,
the MCP Control Center extension inside Packet Tracer, and our built-in connector that
talks to it. Each gets "tested", "should work" or "won't work", and a command that
fixes it. Update TESTED (and README's "Tested with" table: a test keeps them equal)
whenever a proof run passes on a new version (proof/run_pt.py, run_v01.py, run_v02.py).
Pure: everything it looks at is passed in, so it's tested offline.
"""

from __future__ import annotations

from dataclasses import dataclass

TESTED = {
    "python": ((3, 11), (3, 12), (3, 13), (3, 14)),   # CI on Linux, macOS, Windows
    "packet_tracer": ("9.0.0",),               # proof runs (macOS)
    "packet_tracer_min": (8, 2),               # the extension's own minimum (its README)
    "extension": "v0.12.0",                    # pt_setup.EXTENSION, pinned by sha256
    # Owner's decision (plan-v03): Windows is "tested in CI"; Linux "should work".
    "os": {"darwin": "tested", "win32": "tested", "linux": "should work"},
}
INSTALL = "pipx install --force ciscopktrewind"
STORE_PYTHON_FIX = "Install Python from python.org, then reinstall: " + INSTALL

_OS_NAMES = {"darwin": "macOS", "win32": "Windows", "linux": "Linux"}
_OS_NOTES = {"win32": " (tested in CI)"}   # macOS: proof runs on real Packet Tracer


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


def check_os(platform: str, release: str = "", machine: str = "") -> Finding:
    """`platform` is sys.platform; `release` e.g. "15.7" or "11"; `machine` the CPU (arm64, x86_64, AMD64)."""
    key = "linux" if platform.startswith("linux") else platform
    name = _OS_NAMES.get(key, platform)
    found = " ".join(x for x in (name, release) if x) + (f" on {machine}" if machine else "")
    verdict = TESTED["os"].get(key)
    if verdict is None:
        return Finding("System", found, "should work", "not tested on this system; Packet Tracer runs on "
                       "macOS, Windows and Linux")
    if verdict == "should work":
        return Finding("System", found, verdict, "not tested on real Packet Tracer yet; tell the maintainer "
                       "how it goes: ciscopktrewind selftest")
    return Finding("System", found + _OS_NOTES.get(key, ""), verdict)


def is_store_python(*paths: str) -> bool:
    """True for the Microsoft Store's Python (it lives under WindowsApps and can't be used by pipx
    reliably: its sandbox hides files from Packet Tracer and other programs)."""
    for p in paths:
        low = (p or "").replace("/", "\\").lower()
        if "\\windowsapps\\" in low or "pythonsoftwarefoundation.python" in low:
            return True
    return False


def check_interpreter(executable: str, machine: str = "", base: tuple[str, ...] = ()) -> Finding:
    """Which Python program runs ciscopktrewind (several Pythons on one computer are common).
    `base`: sys.base_prefix / sys._base_executable, to see through a pipx or venv."""
    found = executable or "unknown"
    if machine:
        found += f" ({machine})"
    if is_store_python(executable, *base):
        return Finding("Python program", found, "won't work", STORE_PYTHON_FIX)
    return Finding("Python program", found, "tested")


def check_python(version: tuple[int, int]) -> Finding:
    found = f"{version[0]}.{version[1]}"
    if version in TESTED["python"]:
        return Finding("Python", found, "tested")
    if version > TESTED["python"][-1]:
        return Finding("Python", found, "should work", "newer than the tested 3.11-3.14; "
                       "if something breaks, install Python 3.14 and reinstall")
    return Finding("Python", found, "won't work", "install Python 3.11 or newer from python.org, then reinstall: "
                   + INSTALL)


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


def check_connector() -> Finding:
    """The link to Packet Tracer is built in since 0.3 (no packet-tracer-mcp needed)."""
    return Finding("Packet Tracer link", "built in", "tested")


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
