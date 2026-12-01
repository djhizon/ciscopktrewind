"""IOS config text <-> ConfigTree.

`parse` reads `show running-config` / `show startup-config` output as the device
prints it. Indentation gives the hierarchy (IOS indents one space per level).
Lines that carry no configuration are dropped: the "Building configuration..." /
"Current configuration : N bytes" / "Using N bytes" headers, `!` comment lines,
blank lines and the final top-level `end`. Banners are the exception to every
rule: everything between the delimiters is kept verbatim as one node.

`render` writes a tree back out, one space of indentation per level. For
anything a device prints, `render(parse(text))` is the canonical form.
"""

from __future__ import annotations

import re

from .model import ConfigNode, ConfigTree

# Lines that describe the output, not the configuration.
_HEADER = re.compile(
    r"^(Building configuration\.\.\.|Current configuration\s*:\s*\d+ bytes|Using \d+ (out of \d+ )?bytes)\s*$"
)
# "banner motd ^C...^C" as IOS prints it, or "banner motd #...#" as a person types it.
_BANNER = re.compile(r"^banner\s+\S+\s+(?P<rest>.*)$", re.DOTALL)


class ConfigParseError(ValueError):
    """The text can't be read as an IOS config (e.g. a banner that never closes)."""


def parse(text: str) -> ConfigTree:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    # Stack of (indent, text, children list) for the open parents.
    root: list = []
    stack: list[tuple[int, list]] = [(-1, root)]
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        line = raw.rstrip()
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("!") or _HEADER.match(stripped):
            continue
        indent = len(line) - len(stripped)
        if indent == 0 and stripped == "end":
            continue
        if indent == 0 and _BANNER.match(stripped):
            # Banner text is kept exactly: don't trim the first line's trailing spaces,
            # they may be inside the banner (found by the property tests).
            text_, i = _read_banner(raw.lstrip(" "), lines, i)
            node: list = [text_, []]
        else:
            node = [stripped, []]
        while stack[-1][0] >= indent:
            stack.pop()
        stack[-1][1].append(node)
        stack.append((indent, node[1]))
    return ConfigTree(nodes=_freeze(root))


def banner_start(line: str) -> tuple[str, str] | None:
    """For a line that opens a banner: (delimiter, text after it on this line).

    IOS prints "^C"; a person may type any character. Shared with redact.py so
    the two never disagree about where a banner ends.
    """
    m = _BANNER.match(line)
    if not m:
        return None
    rest = m.group("rest")
    if rest.startswith("^C"):
        return "^C", rest[2:]
    if rest:
        return rest[0], rest[1:]
    return None


def _read_banner(first: str, lines: list[str], i: int) -> tuple[str, int]:
    """Return (the banner's full text, index of the line after it)."""
    start = banner_start(first)
    if start is None:
        raise ConfigParseError(f"banner without a delimiter: {first!r}")
    delim, body = start
    if delim in body:
        return first.rstrip(), i              # one-line banner: spaces after it aren't part of it
    parts = [first]
    while i < len(lines):
        raw = lines[i].replace("\r", "")
        i += 1
        parts.append(raw)
        if delim in raw:
            return "\n".join(parts), i
    raise ConfigParseError(f"banner never closes (delimiter {delim!r}): {first!r}")


def _freeze(nodes: list) -> tuple[ConfigNode, ...]:
    return tuple(ConfigNode(text=t, children=_freeze(c)) for t, c in nodes)


def render(tree: ConfigTree) -> str:
    """The tree as config text: one line per node, one space per level, final newline."""
    out: list[str] = []

    def walk(nodes: tuple[ConfigNode, ...], depth: int) -> None:
        for n in nodes:
            out.append(" " * depth + n.text)
            walk(n.children, depth + 1)

    walk(tree.nodes, 0)
    return "\n".join(out) + "\n" if out else ""
