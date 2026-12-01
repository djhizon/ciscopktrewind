"""`ciscopktrewind setup` and `status`: get from zero to connected in plain words.

setup:
  1. find Packet Tracer (macOS, Windows, Linux) and its version;
  2. check that the MCP Control Center extension (Mats2208's, third-party) is installed;
  3. if not: say what it is, ask, download the PINNED release, check its sha256 against
     the table below, and copy it into Packet Tracer's extensions folder. If that folder
     isn't writable (Program Files on Windows), never elevate: keep the verified file in
     Downloads and print the menu clicks instead;
  4. connect and list the lab's devices.

Every system touch (finding apps, downloading, copying, asking, connecting) is a
parameter, so tests never touch the real machine.
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

# The only extension build setup will install. Update deliberately, after testing.
EXTENSION = {
    "version": "v0.12.0",
    "url": "https://github.com/Mats2208/MCP-Packet-Tracer/releases/download/v0.12.0/MCP-Control-Center.pts",
    "sha256": "d2ef03725f0c7128583a8b2a5f6a5e84c477f1ba125c28123da9a9930981f1d0",
    "author": "Mateo Soto Gareca (Mats2208), MIT licence",
}
EXT_DIR, EXT_FILE = "MCPControlCenter", "MCPControlCenter.pts"
_VERSION = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


@dataclass(frozen=True)
class PTInstall:
    version: str
    extensions_dir: Path


def find_packet_tracer(platform: str = sys.platform, roots: list[Path] | None = None) -> list[PTInstall]:
    """Installed copies of Packet Tracer, newest first."""
    found: list[PTInstall] = []
    if platform == "darwin":
        for top in sorted((roots or [Path("/Applications")])[0].glob("Cisco Packet Tracer*")):
            for app in top.glob("Cisco Packet Tracer*.app"):
                found.append(PTInstall(_version(top.name), app / "Contents" / "extensions"))
    elif platform == "win32":
        for base in roots or [Path(os.environ.get("ProgramFiles", r"C:\Program Files"))]:
            for top in base.glob("Cisco Packet Tracer*"):
                found.append(PTInstall(_version(top.name), top / "extensions"))
    else:
        for top in roots or [Path("/opt/pt"), Path("/opt/packettracer")]:
            if top.exists():
                found.append(PTInstall(_version(top.name), top / "extensions"))
    return sorted(found, key=lambda i: [int(x) for x in i.version.split(".") if x.isdigit()], reverse=True)


def _version(name: str) -> str:
    m = _VERSION.search(name)
    return m.group(1) if m else "unknown"


def extension_installed(pt: PTInstall) -> bool:
    return (pt.extensions_dir / EXT_DIR / EXT_FILE).is_file()


def extension_state(pt: PTInstall) -> str:
    """"pinned" (the build we test with), "other" or "missing"."""
    path = pt.extensions_dir / EXT_DIR / EXT_FILE
    try:
        return "pinned" if sha256(path.read_bytes()) == EXTENSION["sha256"] else "other"
    except OSError:
        return "missing"


def bridge_version() -> str | None:
    """The installed packet-tracer-mcp version, or None if the [pt] extra isn't installed."""
    from importlib import metadata
    try:
        return metadata.version("packet-tracer-mcp")
    except metadata.PackageNotFoundError:
        return None


def findings(installs: list[PTInstall] | None = None, python: tuple[int, int] | None = None,
             bridge: str | None | bool = False) -> list:
    """Every version check, for `status` and `setup`."""
    from . import compat
    installs = find_packet_tracer() if installs is None else installs
    pt = installs[0] if installs else None
    out = [compat.check_python(python or sys.version_info[:2]),
           compat.check_packet_tracer(pt.version if pt else None)]
    if pt:
        out.append(compat.check_extension(extension_state(pt), EXTENSION["version"]))
    out.append(compat.check_bridge(bridge_version() if bridge is False else bridge))
    return out


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "ciscopktrewind-setup"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def manual_steps(saved_to: Path) -> str:
    return (f"Add it in Packet Tracer yourself (three clicks):\n"
            f"  Extensions > Scripting > Configure PT Script Modules > Add...\n"
            f"  choose {saved_to}\n"
            f"  then reopen Packet Tracer and click Yes when it asks to enable MCP-Control-Center")


def setup(
    *,
    out: Callable[[str], None] = print,
    ask: Callable[[str], bool],
    find: Callable[[], list[PTInstall]] = find_packet_tracer,
    fetch: Callable[[str], bytes] = download,
    downloads: Path | None = None,
    connect: Callable[[], list[str]] | None = None,
    assume_yes: bool = False,
    repair: bool = False,
    check: Callable[[list[PTInstall]], list] | None = None,
) -> int:
    installs = find()
    if not installs:
        out("Packet Tracer isn't installed (or isn't where it usually is).")
        out("Get it free from https://www.netacad.com/resources/lab-downloads, then run setup again.")
        return 1
    pt = installs[0]
    out(f"Found Packet Tracer {pt.version}" + (f" (also found: {', '.join(i.version for i in installs[1:])};"
                                               " using the newest)" if len(installs) > 1 else "") + ".")
    if check is not None:
        from . import compat
        problems = [f for f in check(installs) if f.verdict != "tested" and f.part != "PT extension"]
        if problems:
            out("Version check:")
            for line in compat.report(problems):
                out(line)

    state = "missing" if repair else extension_state(pt)
    if state == "pinned":
        out(f"The MCP Control Center extension is installed (the tested build, {EXTENSION['version']}).")
    elif state == "other" and not (assume_yes or ask(
            "The MCP Control Center extension in Packet Tracer isn't the build ciscopktrewind is tested with "
            f"({EXTENSION['version']}). If you installed a newer one on purpose for another tool, answer no.\n"
            "Replace it with the tested build?")):
        out("Kept yours. If ciscopktrewind can't connect, run: ciscopktrewind setup --repair")
    elif state == "other":
        state = "missing"
    if state == "missing":
        out("ciscopktrewind talks to Packet Tracer through the MCP Control Center extension,")
        out(f"by {EXTENSION['author']}. Version {EXTENSION['version']}, checked against a known fingerprint.")
        if not (assume_yes or ask("Download and install it now?")):
            out("Skipped. Run setup again when you're ready.")
            return 1
        try:
            data = fetch(EXTENSION["url"])
        except OSError as exc:
            out(f"Couldn't download it ({exc}). Check your internet connection and try again.")
            return 1
        if sha256(data) != EXTENSION["sha256"]:
            out("The download doesn't match the expected fingerprint, so it was NOT installed.")
            return 1
        target = pt.extensions_dir / EXT_DIR / EXT_FILE
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            out(f"Installed into Packet Tracer {pt.version}.")
            out("Now restart Packet Tracer and click Yes when it asks to enable MCP-Control-Center.")
        except OSError:
            folder = downloads or Path.home() / "Downloads"
            folder.mkdir(parents=True, exist_ok=True)
            saved = folder / EXT_FILE
            saved.write_bytes(data)
            out(f"Packet Tracer's folder needs admin rights, so the checked file was saved to {saved}.")
            out(manual_steps(saved))
            return 1

    if connect is None:
        return 0
    try:
        devices = connect()
    except Exception as exc:                       # noqa: BLE001 - any failure is reported in words
        out(f"Not connected yet: {exc}")
        out("Open Packet Tracer, then Extensions > MCP BUILDER. If it says offline, use Tools > Reload token.")
        return 1
    shown = ", ".join(devices[:8]) + (f" and {len(devices) - 8} more" if len(devices) > 8 else "")
    out(f"Connected. Your lab has {len(devices)} device{'s' if len(devices) != 1 else ''}"
        f"{': ' + shown if devices else ''}.")
    out("Next: ciscopktrewind start")
    return 0
