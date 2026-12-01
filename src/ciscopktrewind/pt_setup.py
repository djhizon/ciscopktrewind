"""`ciscopktrewind setup` and `status`: get from zero to connected in plain words.

setup:
  1. find every copy of Packet Tracer (macOS, Windows, Linux) and its version, in all
     the usual places (also ~/Applications, Program Files (x86), a renamed or translocated
     app, and the copy that is running);
  2. say which copies have the MCP Control Center extension (Mats2208's, third-party);
  3. if the one we use has none: say what it is, ask, take the PINNED release (download,
     or `--file` for a copy downloaded by hand), check its sha256 against the table below,
     and copy it into Packet Tracer's extensions folder. Offer the same for the other
     copies. If a folder isn't writable (Program Files on Windows, App Management on
     macOS), never elevate: keep the verified file in Downloads and print the menu clicks;
  4. after installing: print numbered steps (reopen Packet Tracer, enable the extension,
     run setup again) and stop. Otherwise connect and list the lab's devices; if that
     fails, the staged diagnosis (pt_bridge.diagnose) names the one missing step.

status: `status_report()` returns the lines `status` prints plus the same facts as data.

Every system touch (finding apps, processes, downloading, reading and copying files,
asking, connecting) is a parameter, so tests never touch the real machine.
"""

from __future__ import annotations

import errno
import hashlib
import os
import platform as _platform
import re
import subprocess
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

# The only extension build setup will install. Update deliberately, after testing.
EXTENSION = {
    "version": "v0.12.0",
    "url": "https://github.com/Mats2208/MCP-Packet-Tracer/releases/download/v0.12.0/MCP-Control-Center.pts",
    "sha256": "d2ef03725f0c7128583a8b2a5f6a5e84c477f1ba125c28123da9a9930981f1d0",
    "author": "Mateo Soto Gareca (Mats2208), MIT licence",
}
EXT_DIR, EXT_FILE = "MCPControlCenter", "MCPControlCenter.pts"
_VERSION = re.compile(r"(\d+\.\d+(?:\.\d+)?)")
_PROCESS = {"win32": ("PacketTracer.exe",), "other": ("PacketTracer", "PacketTracer7")}

# Messages (plain words plus the exact next command).
NEXT_STEPS = ("Next:\n"
              "  1. Quit and reopen Packet Tracer\n"
              "  2. Click Yes when it asks to enable MCP-Control-Center\n"
              "  3. Run: ciscopktrewind setup")
APP_MANAGEMENT = ("macOS blocked writing into the Packet Tracer app (Privacy & Security > App Management).\n"
                  "To let setup do it: System Settings > Privacy & Security > App Management, turn on your "
                  "terminal app, then run: ciscopktrewind setup")
TRANSLOCATED = ("Packet Tracer {version} is running from a temporary read-only copy that macOS made "
                "(it wasn't moved into Applications). Quit it, move \"Cisco Packet Tracer\" into your "
                "Applications folder, open it from there, then run: ciscopktrewind setup")
DOWNLOAD_FAILED = ("Couldn't download the extension ({why}).\n"
                   "Download it in your browser from:\n  {url}\n"
                   "then run: ciscopktrewind setup --file \"<the downloaded file>\"")
PT_UPDATED = ("Packet Tracer {new} doesn't have the extension yet (was Packet Tracer updated?). "
              "Run setup again: ciscopktrewind setup")


@dataclass(frozen=True)
class PTInstall:
    version: str
    extensions_dir: Path
    app: Path | None = None              # the .app bundle or install folder (for messages)
    translocated: bool = False           # macOS App Translocation: a read-only temporary copy


# --- finding Packet Tracer -------------------------------------------------------------

def _home() -> Path:
    try:
        return Path.home()
    except (RuntimeError, KeyError):
        return Path("~")


def default_roots(platform: str = sys.platform, env: dict | None = None) -> list[Path]:
    """Where Packet Tracer usually is."""
    env = os.environ if env is None else env
    if platform == "darwin":
        return [Path("/Applications"), _home() / "Applications"]
    if platform == "win32":
        out: list[Path] = []
        for var, default in (("ProgramFiles", r"C:\Program Files"), ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                             ("ProgramW6432", None)):
            value = env.get(var) or default
            if value and Path(value) not in out:
                out.append(Path(value))
        return out
    return [Path("/opt/pt"), Path("/opt/packettracer"), _home() / "pt"]


def _run(run, args: list[str], timeout: float = 10.0):
    return run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def pt_running(platform: str = sys.platform, run=subprocess.run) -> bool | None:
    """Is Packet Tracer running? `pgrep -x` / `tasklist` (no psutil). None: couldn't tell."""
    try:
        if platform == "win32":
            r = _run(run, ["tasklist", "/FI", "IMAGENAME eq PacketTracer.exe", "/NH"])
            if r.returncode != 0:
                return None
            return "packettracer.exe" in (r.stdout or "").lower()
        seen = None
        for name in _PROCESS["other"]:
            r = _run(run, ["pgrep", "-x", name])
            if r.returncode == 0:
                return True
            if r.returncode == 1:
                seen = False
        return seen
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def running_app_paths(platform: str = sys.platform, run=subprocess.run) -> list[Path]:
    """Where the running Packet Tracer lives (macOS: the .app bundle; Windows: the install
    folder), so a renamed, moved or translocated copy is found too. Empty if not running."""
    out: list[Path] = []
    try:
        if platform == "darwin":
            r = _run(run, ["ps", "-axww", "-o", "comm="])
            for line in (r.stdout or "").splitlines():
                line = line.strip()
                if line.endswith("/Contents/MacOS/PacketTracer"):
                    app = Path(line[: -len("/Contents/MacOS/PacketTracer")])
                    if app not in out:
                        out.append(app)
        elif platform == "win32":
            if not pt_running(platform, run):
                return []
            r = _run(run, ["powershell", "-NoProfile", "-Command",
                           "(Get-Process -Name PacketTracer -ErrorAction SilentlyContinue).Path"], timeout=15)
            for line in (r.stdout or "").splitlines():
                exe = PureWindowsPath(line.strip())
                if exe.name.lower() == "packettracer.exe":
                    top = Path(exe.parent.parent if exe.parent.name.lower() == "bin" else exe.parent)
                    if top not in out:
                        out.append(top)
    except (OSError, subprocess.SubprocessError, ValueError):
        return out
    return out


def _version(name: str) -> str:
    m = _VERSION.search(name)
    return m.group(1) if m else "unknown"


def _version_key(i: PTInstall):
    nums = [int(x) for x in i.version.split(".") if x.isdigit()]
    return (1, nums) if nums else (0, [])


def _mac_app(app: Path, top_name: str = "") -> PTInstall:
    version = _version(top_name) if _version(top_name) != "unknown" else _version(app.name)
    return PTInstall(version, app / "Contents" / "extensions", app, "AppTranslocation" in app.parts)


def _is_dir(p: Path) -> bool:
    try:
        return p.is_dir()
    except OSError:
        return False


def find_packet_tracer(platform: str = sys.platform, roots: list[Path] | None = None,
                       running: list[Path] | None = None) -> list[PTInstall]:
    """Installed copies of Packet Tracer, newest first.

    `roots` default to default_roots(); `running` to the running copy's path (looked up
    only when `roots` isn't given, so tests never see the real machine)."""
    if running is None:
        running = running_app_paths(platform) if roots is None else []
    roots = default_roots(platform) if roots is None else roots
    found: list[PTInstall] = []
    if platform == "darwin":
        for root in roots:
            for top in sorted(_safe_glob(root, "Cisco Packet Tracer*")):
                if top.suffix == ".app":                      # a bundle straight in Applications
                    found.append(_mac_app(top))
                    continue
                for app in sorted(_safe_glob(top, "Cisco Packet Tracer*.app")):
                    found.append(_mac_app(app, top.name))
        for app in running:
            found.append(_mac_app(app, app.parent.name if _version(app.parent.name) != "unknown" else ""))
    elif platform == "win32":
        for base in roots:
            for top in sorted(_safe_glob(base, "Cisco Packet Tracer*")):
                if _is_dir(top):
                    found.append(PTInstall(_version(top.name), top / "extensions", top))
        for top in running:
            found.append(PTInstall(_version(top.name), top / "extensions", top))
    else:
        for top in list(roots) + list(running):
            if _is_dir(top):
                found.append(PTInstall(_version(top.name), top / "extensions", top))
    unique: dict[str, PTInstall] = {}
    for i in found:
        unique.setdefault(os.path.normcase(str(i.extensions_dir)), i)
    return sorted(unique.values(), key=_version_key, reverse=True)


def _safe_glob(base: Path, pattern: str) -> list[Path]:
    try:
        return list(base.glob(pattern))
    except OSError:
        return []


# --- the extension --------------------------------------------------------------------------

def extension_installed(pt: PTInstall) -> bool:
    return (pt.extensions_dir / EXT_DIR / EXT_FILE).is_file()


def extension_state(pt: PTInstall) -> str:
    """"pinned" (the build we test with), "other" or "missing"."""
    path = pt.extensions_dir / EXT_DIR / EXT_FILE
    try:
        return "pinned" if sha256(path.read_bytes()) == EXTENSION["sha256"] else "other"
    except OSError:
        return "missing"


def choose(installs: list[PTInstall], states: dict | None = None) -> PTInstall | None:
    """The copy we use: the newest with the tested extension, else the newest with any
    build of it, else the newest."""
    if not installs:
        return None
    states = states if states is not None else {i: extension_state(i) for i in installs}
    for want in ("pinned", "other"):
        for i in installs:
            if states.get(i) == want:
                return i
    return installs[0]


def pt_updated(installs: list[PTInstall], states: dict) -> PTInstall | None:
    """The newest copy, when it lacks the extension but an older copy has it (Packet Tracer
    was updated into a new version folder)."""
    if len(installs) < 2 or states.get(installs[0]) != "missing":
        return None
    return installs[0] if any(states.get(i) != "missing" for i in installs[1:]) else None


_STATE_WORDS = {"pinned": "has the extension (tested build)", "other": "has a different build of the extension",
                "missing": "no extension"}


def _describe(i: PTInstall, state: str) -> str:
    where = f" at {i.app}" if i.app is not None else ""
    return f"Packet Tracer {i.version}{where}: {_STATE_WORDS[state]}"


# --- version checks -------------------------------------------------------------------------

def system_info() -> dict:
    """The facts about this computer that status shows (no secrets)."""
    if sys.platform == "darwin":
        release = _platform.mac_ver()[0]
    elif sys.platform == "win32":
        release = _platform.release()
    else:
        release = ""
    return {"platform": sys.platform, "release": release, "machine": _platform.machine(),
            "executable": sys.executable or "", "python": list(sys.version_info[:3]),
            "base": [p for p in (getattr(sys, "_base_executable", ""), sys.base_prefix) if p]}


def findings(installs: list[PTInstall] | None = None, python: tuple[int, int] | None = None,
             info: dict | None = None) -> list:
    """Every version check, for `status` and `setup`."""
    from . import compat
    installs = find_packet_tracer() if installs is None else installs
    info = system_info() if info is None else info
    states = {i: extension_state(i) for i in installs}
    pt = choose(installs, states)
    out = [compat.check_os(info.get("platform", sys.platform), info.get("release", ""), info.get("machine", "")),
           compat.check_python(python or tuple(info.get("python", sys.version_info[:2]))[:2]),
           compat.check_interpreter(info.get("executable", ""), info.get("machine", ""), tuple(info.get("base", ()))),
           compat.check_packet_tracer(pt.version if pt else None)]
    if pt:
        out.append(compat.check_extension(states[pt], EXTENSION["version"]))
    out.append(compat.check_connector())
    return out


def status_report(*, installs: list[PTInstall] | None = None, info: dict | None = None,
                  connect: Callable[[], list[str]] | None = None,
                  diagnose: Callable[[bool | None], str] | None = None,
                  running: Callable[[], bool | None] | None = None,
                  version: str | None = None) -> tuple[list[str], dict]:
    """(lines `status` prints, the same as JSON-able data).

    `connect()` lists the lab's device names (raises when not connected); `diagnose(pt_running)`
    is pt_bridge.diagnose's one-sentence cause; `running()` is pt_running. Data keys: version,
    system {platform, release, machine, executable, python}, findings [{part, found, verdict,
    fix}], packet_tracer [{version, path, extension}], using, pt_updated, problems (int: rows
    that won't work), connected (bool or None when not checked), devices, diagnosis."""
    from . import __version__, compat
    installs = find_packet_tracer() if installs is None else installs
    info = system_info() if info is None else info
    states = {i: extension_state(i) for i in installs}
    pt = choose(installs, states)
    found = findings(installs, info=info)
    lines = [f"ciscopktrewind {version or __version__}. Versions on this computer:"]
    lines += compat.report(found)
    if len(installs) > 1:
        lines.append("Packet Tracer copies on this computer:")
        lines += [f"  {_describe(i, states[i])}" + ("  <- used" if i is pt else "") for i in installs]
    updated = pt_updated(installs, states)
    if updated is not None:
        lines.append(PT_UPDATED.format(new=updated.version))
    data: dict = {
        "version": version or __version__,
        "system": {k: info.get(k) for k in ("platform", "release", "machine", "executable", "python")},
        "findings": [{"part": f.part, "found": f.found, "verdict": f.verdict, "fix": f.fix} for f in found],
        "packet_tracer": [{"version": i.version, "path": str(i.app or i.extensions_dir), "extension": states[i]}
                          for i in installs],
        "using": pt.version if pt else None,
        "pt_updated": updated.version if updated else None,
        "problems": sum(1 for f in found if f.verdict == "won't work"),
        "connected": None, "devices": [], "diagnosis": None,
    }
    if connect is not None:
        try:
            names = list(connect())
            data["connected"], data["devices"] = True, names
            lines.append(f"Connected: yes. Lab devices: {', '.join(names) if names else 'none'}.")
        except Exception as exc:                     # noqa: BLE001 - any failure is reported in words
            cause = explain_unreachable(diagnose, running, exc)
            data["connected"], data["diagnosis"] = False, cause
            lines.append(f"Connected: no. {cause}")
    return lines, data


def explain_unreachable(diagnose, running, exc: BaseException) -> str:
    """One plain cause (with what to do), from pt_bridge.diagnose when given."""
    if diagnose is None:
        return (f"{exc}. Open Packet Tracer, then Extensions > MCP BUILDER "
                "(if it says offline: Tools > Reload token). Then run: ciscopktrewind setup")
    try:
        is_running = running() if running is not None else None
    except Exception:                                # noqa: BLE001
        is_running = None
    try:
        cause = diagnose(is_running)
    except Exception as dexc:                        # noqa: BLE001
        cause = f"couldn't tell why ({dexc})"
    from .transports import pt_bridge
    if cause == pt_bridge.DIAG_OK:
        return "It connected just now. Run: ciscopktrewind setup"
    return f"{cause} Then run: ciscopktrewind setup"


def default_diagnose(pt_is_running: bool | None) -> str:
    """The real staged diagnosis (hosts a bridge for a few seconds when none runs)."""
    from .transports import pt_bridge
    return pt_bridge.diagnose(pt_running=pt_is_running)


# --- installing -------------------------------------------------------------------------------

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


def _blocked_reason(exc: OSError, pt: PTInstall, platform: str) -> str:
    if pt.translocated or exc.errno == errno.EROFS:
        return TRANSLOCATED.format(version=pt.version)
    if platform == "darwin" and exc.errno == errno.EPERM:
        return APP_MANAGEMENT
    if exc.errno in (errno.EACCES, errno.EPERM):
        return f"Packet Tracer {pt.version}'s folder needs admin rights, so setup didn't write into it."
    return f"Couldn't write into Packet Tracer {pt.version}'s folder ({exc.strerror or exc})."


def _write(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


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
    file: str | os.PathLike | None = None,
    diagnose: Callable[[bool | None], str] | None = None,
    running: Callable[[], bool | None] | None = None,
    write: Callable[[Path, bytes], None] = _write,
    platform: str = sys.platform,
) -> int:
    """Returns 0 when connected, or when the extension was just installed (the numbered
    steps say what to do next); 1 otherwise. `file`: a .pts downloaded by hand (checked
    against the same sha256). `diagnose(pt_running)`: pass default_diagnose in the CLI."""
    installs = find()
    if not installs:
        out("Packet Tracer isn't installed (or isn't where it usually is).")
        out("Get it free from https://www.netacad.com/resources/lab-downloads, then run: ciscopktrewind setup")
        return 1
    states = {i: extension_state(i) for i in installs}
    pt = choose(installs, states)
    if len(installs) == 1:
        out(f"Found Packet Tracer {pt.version}.")
    else:
        out("Found these copies of Packet Tracer:")
        for i in installs:
            out(f"  {_describe(i, states[i])}")
        out(f"Using Packet Tracer {pt.version}" + (" (the newest with the extension)."
                                                   if states[pt] != "missing" else " (the newest)."))
    if check is not None:
        from . import compat
        problems = [f for f in check(installs) if f.verdict != "tested" and f.part != "PT extension"]
        if problems:
            out("Version check:")
            for line in compat.report(problems):
                out(line)

    cache: dict = {}

    def get_data() -> bytes | None:
        if "data" in cache:
            return cache["data"]
        data = None
        if file is not None:
            try:
                data = Path(file).read_bytes()
            except OSError as exc:
                out(f"Couldn't read {file} ({exc.strerror or exc}). Check the path, then run: "
                    "ciscopktrewind setup --file \"<the downloaded file>\"")
        else:
            try:
                data = fetch(EXTENSION["url"])
            except (OSError, ValueError) as exc:
                out(DOWNLOAD_FAILED.format(why=getattr(exc, "reason", None) or exc, url=EXTENSION["url"]))
        if data is not None and sha256(data) != EXTENSION["sha256"]:
            out(("That file" if file is not None else "The download") + " doesn't match the expected "
                "fingerprint, so it was NOT installed.")
            out(f"Get {EXTENSION['version']} from {EXTENSION['url']}, then run: "
                "ciscopktrewind setup --file \"<the downloaded file>\"")
            data = None
        cache["data"] = data
        return data

    installed: list[PTInstall] = []
    by_hand: list[PTInstall] = []
    untested: list[PTInstall] = []             # a different build we couldn't replace
    blocked = False

    def try_connect_quiet() -> bool:
        if connect is None:
            return False
        try:
            connect()
        except Exception:                          # noqa: BLE001
            return False
        return True

    def install(target_pt: PTInstall) -> bool | None:
        """True installed, False blocked (manual steps printed), None no file."""
        nonlocal blocked
        data = get_data()
        if data is None:
            return None
        target = target_pt.extensions_dir / EXT_DIR / EXT_FILE
        backup_failed: OSError | None = None
        try:
            old = target.read_bytes()
        except OSError:
            old = None
        if old is not None and sha256(old) != EXTENSION["sha256"]:
            bak = target.with_name(EXT_FILE + ".bak")
            out(f"Packet Tracer {target_pt.version} has a different build of the extension "
                f"(fingerprint {sha256(old)[:12]}) at {target}.")
            try:
                bak.write_bytes(old)
            except OSError as exc:
                if exc.errno in (errno.EPERM, errno.EACCES, errno.EROFS) or target_pt.translocated:
                    # the folder can't be written at all: same as a blocked write, so the user gets the manual steps
                    backup_failed = exc
                else:
                    out(f"Couldn't keep a copy of it ({exc.strerror or exc}), so it was NOT replaced.")
                    return False
            else:
                out(f"Kept your copy as {bak}.")
        try:
            if backup_failed is not None:
                raise backup_failed
            if target_pt.translocated:
                raise OSError(errno.EROFS, "read-only")
            write(target, data)
        except OSError as exc:
            out(_blocked_reason(exc, target_pt, platform))
            if backup_failed is not None and try_connect_quiet():
                # a different build is there and can't be touched, yet Packet Tracer answers: it is running
                # that untested build, so never call this "added by hand" or a plain success
                folder = downloads or _home() / "Downloads"
                try:
                    folder.mkdir(parents=True, exist_ok=True)
                    saved = folder / EXT_FILE
                    saved.write_bytes(data)
                except OSError:
                    saved = Path("<the downloaded file>")
                out(f"A different build of the extension is installed at {target} and that folder can't be "
                    "changed, so it was NOT replaced. "
                    + ("With more than one Packet Tracer install, the copy that answers may be a different one."
                       if len(installs) > 1 else "Packet Tracer answers, but it is running that untested build."))
                out(f"To switch to the tested build, replace {target} with the checked file ({saved}), "
                    "or remove it and add the checked file by hand, then run: ciscopktrewind setup --repair")
                out(manual_steps(saved))
                untested.append(target_pt)
                return False
            if try_connect_quiet():
                # added by hand earlier: it answers, so there's nothing to install
                out("The extension isn't in that folder, but Packet Tracer answers, so it was added by hand. "
                    "Nothing was changed.")
                by_hand.append(target_pt)
                return False
            folder = downloads or _home() / "Downloads"
            try:
                folder.mkdir(parents=True, exist_ok=True)
                saved = folder / EXT_FILE
                saved.write_bytes(data)
            except OSError as exc2:
                out(f"Couldn't save the checked file either ({exc2.strerror or exc2}). "
                    f"Download it from {EXTENSION['url']} and add it by hand:")
                saved = Path("<the downloaded file>")
            else:
                out(f"The checked file was saved to {saved}.")
            out(manual_steps(saved))
            blocked = True
            return False
        installed.append(target_pt)
        out(f"Installed into Packet Tracer {target_pt.version}.")
        return True

    def try_connect() -> int | None:
        """0 when Packet Tracer answers (the extension works wherever it was added), else None."""
        if connect is None:
            return None
        try:
            devices = connect()
        except Exception:                          # noqa: BLE001
            return None
        shown = ", ".join(devices[:8]) + (f" and {len(devices) - 8} more" if len(devices) > 8 else "")
        out(f"Connected. Your lab has {len(devices)} device{'s' if len(devices) != 1 else ''}"
            f"{': ' + shown if devices else ''}.")
        out("Next: ciscopktrewind start")
        return 0

    state = "missing" if repair else states[pt]
    if state == "pinned":
        out(f"The MCP Control Center extension is installed (the tested build, {EXTENSION['version']}).")
    elif state == "other" and not (repair if assume_yes else ask(
            "The MCP Control Center extension in Packet Tracer isn't the build ciscopktrewind is tested with "
            f"({EXTENSION['version']}). If you installed a newer one on purpose for another tool, answer no.\n"
            "Replace it with the tested build?")):
        out("Kept yours. If ciscopktrewind can't connect, run: ciscopktrewind setup --repair")
    elif state == "other":
        state = "missing"
    if state == "missing":
        out("ciscopktrewind talks to Packet Tracer through the MCP Control Center extension,")
        out(f"by {EXTENSION['author']}. Version {EXTENSION['version']}, checked against a known fingerprint.")
        if not (assume_yes or ask("Install it now?" if file is not None else "Download and install it now?")):
            out("Skipped. When you're ready, run: ciscopktrewind setup")
            return 1
        if install(pt) is None:
            return 1

    for other in installs:
        if other is pt or states[other] == "pinned":
            continue
        why = (" (it's newer: was Packet Tracer updated?)" if _version_key(other) > _version_key(pt) else "")
        differs = states[other] == "other"
        if differs and assume_yes and not repair:
            out(f"Left Packet Tracer {other.version} as it is (it has a different build of the extension). "
                "To replace it, run: ciscopktrewind setup --repair")
            continue
        q = (f"Packet Tracer {other.version} doesn't have the tested extension{why}. "
             + ("It has a different build; if you installed it on purpose for another tool, answer no. "
                if differs else "") + "Install it there too?")
        if assume_yes or ask(q):
            if install(other) is None:
                break
        else:
            out(f"Left Packet Tracer {other.version} as it is. To add it later, run: ciscopktrewind setup")

    if installed:
        out(NEXT_STEPS)
        if untested and repair:
            out("Another Packet Tracer install still has an untested build that couldn't be replaced.")
            return 1
        return 0
    if untested and repair:
        return 1                                   # --repair was asked to fix it and could not
    if (by_hand or untested) and not blocked:
        return try_connect() or 0
    if blocked:
        return 1
    if connect is None:
        return 0
    try:
        devices = connect()
    except Exception as exc:                       # noqa: BLE001 - any failure is reported in words
        out(f"Not connected yet. {explain_unreachable(diagnose, running, exc)}")
        return 1
    shown = ", ".join(devices[:8]) + (f" and {len(devices) - 8} more" if len(devices) > 8 else "")
    out(f"Connected. Your lab has {len(devices)} device{'s' if len(devices) != 1 else ''}"
        f"{': ' + shown if devices else ''}.")
    out("Next: ciscopktrewind start")
    return 0
