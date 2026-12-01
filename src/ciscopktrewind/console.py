"""Turn a device's console text, read again and again, into a log of what was typed.

Packet Tracer keeps each device's CLI-tab text in a buffer of about 10,000 characters
(spike 4) that it trims from the front as it fills (spike S7). We read the whole
buffer on every poll; a ConsoleTracker keeps the text already logged and works out
what is new:

  - only COMPLETE lines (up to the last newline) are ever logged: the half-typed line,
    the prompt and a `--More--` pause are re-read next time (spike S5: completed
    lines are never rewritten);
  - new text is found by overlap: the start of the current buffer is located inside
    the previous one, which survives front trims exactly (S7: 22 trims, 0 lost);
  - if no overlap exists, text was lost between two reads: a "gap" entry says so.
    If the overlap is ambiguous (repeated identical text), that is flagged too.

Every command and output is redacted before it leaves this module: the log never
holds a secret a student typed (plan-cli-log.md decision 1).
Pure logic: no Packet Tracer calls.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

from .redact import REDACTED, redact, redact_command

_MORE = re.compile(r"\s*--More--\s*")
_PROMPT = re.compile(r"^(?P<host>[A-Za-z0-9._-]{1,63})(?:\((?P<mode>[^)\s]{1,40})\))?(?P<sym>[>#])(?P<rest>.*)$")
_SEED = 64                                     # characters used to find the overlap
# Packet Tracer cuts about 6,000 characters (to a line boundary) off the front when the
# buffer passes ~10,000 (fixture r1-session.json: 6,011-6,068). Used only to choose between
# overlaps when the text repeats (the same `show` typed twice), never to invent text.
_TRIM_CUT, _TRIM_SLACK = 6000, 600
_CURSOR = 512                                  # characters hashed to resume after a restart
# A log message printed while a prompt waits gets the student's next command glued on
# (PT prints "...Configured from console by consoleshow ip int brief"). Known endings:
# On switches PT puts the message on its own line instead, and the echo on the next:
#   Switch#  /  %SYS-5-CONFIG_I: Configured from console by console  /  show vlan brief
_LOGLINE = re.compile(r"\b[A-Z0-9_]+-\d-[A-Z0-9_]+: ")
_GLUED = re.compile(r"^(?P<msg>.*\b[A-Z0-9_]+-\d-[A-Z0-9_]+: .*?(?:by console|changed state to "
                    r"(?:administratively )?(?:up|down)))(?P<cmd>\S.*)$")
# Defect 16: a prompt the tracker doesn't know (booting, display name != hostname, hostname
# changed outside the console) leaves typed commands in output blocks. Any line shaped like
# a prompt gets its command part redacted: fail closed.
_PROMPT_SHAPES = (
    re.compile(r"^(?P<prompt>.*?\(config[^)]*\)#)(?P<cmd>.*)$"),   # <anything>(config...)#cmd
    # a log message with the prompt glued on: "...by consoleR1#enable secret x"
    re.compile(r"^(?P<prompt>.*?\b[A-Z0-9_]+-\d-[A-Z0-9_]+: .*?(?:by console|changed state to "
               r"(?:administratively )?(?:up|down))[^\s#>]*[#>])(?P<cmd>.*)$"),
    re.compile(r"^(?P<prompt>\s*[^\s#>]+#)(?P<cmd>.*)$"),           # <word>#cmd
    re.compile(r"^(?P<prompt>\s*[^\s#>]+>)(?P<cmd>.*)$"),           # <word>>cmd
)


# An answer typed into the IOS setup dialog: "Enter enable secret: cisco".
_DIALOG = re.compile(r"^(?P<prompt>.*?Enter .*?(?:secret|password)\s*:\s*)(?P<answer>\S.*)$", re.IGNORECASE)


def _redact_prompt_line(line: str) -> str:
    """A console output line with the command after any prompt-shaped start redacted, and any
    answer typed into the setup dialog hidden."""
    d = _DIALOG.match(line)
    if d:
        return d.group("prompt") + REDACTED
    for rx in _PROMPT_SHAPES:
        m = rx.match(line)
        if m and m.group("cmd").strip():
            return m.group("prompt") + redact_command(m.group("cmd"))
    return line


@dataclass(frozen=True)
class LogEntry:
    kind: str                                  # "cmd", "out", "gap"
    at: str                                    # when it was first seen (UTC)
    since: str                                 # previous read: the real time is between the two
    prompt: str = ""                           # for "cmd": e.g. R1(config-if)#
    mode: str = ""                             # for "cmd": e.g. config-if ("" = exec)
    text: str = field(default="", repr=False)  # redacted command, output, or gap reason
    error: bool = False                        # "out" that IOS rejected (% Invalid input ...)
    earlier: bool = False                      # was already in the buffer before watching began

    def to_json(self, device: str) -> dict:
        d = {k: v for k, v in asdict(self).items() if v not in ("", False)}
        return {"device": device, **d}


def stitch(prev: str, cur: str) -> tuple[str, str]:
    """(new text, how): how is "append", "trim", "ambiguous" or "lost"."""
    if cur.startswith(prev):
        return cur[len(prev):], "append"
    seed = cur[:_SEED]
    starts = []
    t = prev.find(seed)
    while t != -1:
        if cur.startswith(prev[t:]):
            starts.append(t)
        t = prev.find(seed, t + 1)
    if not starts:
        return cur, "lost"
    if len(starts) > 1:
        likely = [t for t in starts if _TRIM_CUT <= t <= _TRIM_CUT + _TRIM_SLACK]
        if len(likely) != 1:                   # keep the longest overlap: may miss repeats
            return cur[len(prev) - starts[0]:], "ambiguous"
        starts = likely
    return cur[len(prev) - starts[0]:], "trim"


class ConsoleTracker:
    """One per device. Feed it every read of the console; it returns new log entries."""

    def __init__(self, hostname: str, cursor: dict | None = None):
        self.hostnames = {hostname}
        self.prev: str | None = None           # committed text already logged
        self.resume_from = cursor              # from a previous run: skip what it logged
        self.last_at = ""
        self._waiting = ""                     # a bare prompt last seen (for glued commands)
        self._after_log = False                # ...followed only by log messages since

    def feed(self, output: str, hostname: str, at: str) -> list[LogEntry]:
        self.hostnames.add(hostname)
        committed = output[: output.rfind("\n") + 1]
        since, self.last_at = self.last_at, at
        if self.prev is None:                  # first read: what was there before watching
            self.prev = committed
            cut = _find_cursor(committed, self.resume_from)
            if cut is not None:                # a previous run logged up to here
                self._parse(committed[:cut], at, since)   # (learns the prompt state only)
                return self._parse(committed[cut:], at, since)
            return self._parse(committed, at, since, earlier=True)
        new, how = stitch(self.prev, committed)
        self.prev = committed
        entries: list[LogEntry] = []
        if how == "lost":
            entries.append(LogEntry("gap", at, since, text="console text was lost between two reads "
                                                             "(trimmed or cleared); some lines may be missing"))
            new = new[new.find("\n") + 1:] if not new.startswith(tuple(self._prompts())) else new
        elif how == "ambiguous":
            entries.append(LogEntry("gap", at, since, text="repeated identical lines; some may be missing"))
        return entries + self._parse(new, at, since)

    def cursor(self) -> dict | None:
        """Where the log stands, as a hash: no console text is kept on disk."""
        if self.prev is None or len(self.prev) < _CURSOR:
            return None
        return {"n": _CURSOR, "sha256": hashlib.sha256(self.prev[-_CURSOR:].encode()).hexdigest()}

    def _prompts(self) -> list[str]:
        return list(self.hostnames)

    def _parse(self, text: str, at: str, since: str, earlier: bool = False) -> list[LogEntry]:
        out: list[LogEntry] = []
        block: list[str] = []

        def flush() -> None:
            if block and any(l.strip() for l in block):
                body = redact("\n".join(_redact_prompt_line(l) for l in block).rstrip("\n\t ").lstrip("\n"))
                err = any(l.lstrip().startswith("% ") for l in block)  # % Invalid / Incomplete / Ambiguous
                out.append(LogEntry("out", at, since, text=body, error=err, earlier=earlier))
            block.clear()

        def command(prompt: str, mode: str, typed: str) -> None:
            out.append(LogEntry("cmd", at, since, prompt=prompt, mode=mode,
                                text=redact_command(typed), earlier=earlier))
            parts = typed.split()
            if len(parts) >= 2 and len(parts[0]) >= 4 and "hostname".startswith(parts[0].lower()):
                self.hostnames.add(parts[1])   # the prompt changes from the next line on

        for raw in text.split("\n")[:-1] if text.endswith("\n") else text.split("\n"):
            line = _MORE.sub("", raw.replace("\r", ""))
            if not line.strip() and "--More--" in raw:
                continue                       # PT drops these itself; real IOS leaves them
            m = _PROMPT.match(line)
            if m and (m.group("mode") or "").startswith("config"):
                self.hostnames.add(m.group("host"))   # a config prompt: the hostname is this
            g = _GLUED.match(line) if self._waiting else None
            if m and m.group("host") in self.hostnames:
                flush()
                typed = m.group("rest").strip()
                prompt = line[: len(line) - len(m.group("rest"))]
                self._waiting, self._after_log = ("" if typed else prompt), False
                if typed:
                    command(prompt, m.group("mode") or "", typed)
            elif g:
                block.append(g.group("msg"))
                flush()
                pm = _PROMPT.match(self._waiting)
                command(self._waiting, (pm.group("mode") if pm else "") or "", g.group("cmd").strip())
                self._waiting, self._after_log = "", False
            elif self._waiting and line.strip() and _LOGLINE.search(line):
                block.append(line)                 # a log message while the prompt waits
                self._after_log = True
            elif self._waiting and self._after_log and line.strip():
                flush()                            # the command echoed after that message
                pm = _PROMPT.match(self._waiting)
                command(self._waiting, (pm.group("mode") if pm else "") or "", line.strip())
                self._waiting, self._after_log = "", False
            else:
                if line.strip():
                    self._waiting, self._after_log = "", False
                block.append(line)
        flush()
        return out


def _find_cursor(text: str, cursor: dict | None) -> int | None:
    """End position of the last logged text inside `text`, or None if not found."""
    if not cursor or not isinstance(cursor.get("n"), int) or not isinstance(cursor.get("sha256"), str):
        return None
    n, want = cursor["n"], cursor["sha256"]
    for end in range(len(text), n - 1, -1):
        if text[end - 1] == "\n" and hashlib.sha256(text[end - n:end].encode()).hexdigest() == want:
            return end
    return None
