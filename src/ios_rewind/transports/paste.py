"""Paste mode: a plan as text a person pastes into any IOS terminal.

Unlike the PT transport (which types through an API and must never send `end`),
this text is for the user's own terminal: it starts with `configure terminal`,
leaves each sub-mode with `exit`, and finishes with `end`.

Lines that carry a secret are left out unless the caller asks for them: a pasted
`<redacted>` would set the password to that literal text.
"""

from __future__ import annotations

from ..model import ConfigNode, RestorePlan
from ..plan import typeable
from ..redact import find_secrets


def render(p: RestorePlan, show_secrets: bool = False) -> tuple[str, int]:
    """(text to paste, number of secret lines left out)."""
    out = ["configure terminal"]
    held_back = 0

    def emit(line: str, depth: int) -> None:
        nonlocal held_back
        if not show_secrets and find_secrets(line):
            held_back += 1
            out.append(" " * depth + "! (line with a secret left out; use --show-secrets to include it)")
        else:
            out.append(" " * depth + line)

    def block(children: tuple[ConfigNode, ...], depth: int) -> None:
        for child in children:
            emit(typeable(child.text), depth)
            if child.children:
                block(child.children, depth + 1)
                out.append(" " * depth + "exit")

    for step in p.steps:
        for depth, container in enumerate(step.parent):
            emit(container, depth)
        depth = len(step.parent)
        emit(typeable(step.line), depth)
        if step.children:
            block(step.children, depth + 1)
            out.append(" " * (depth + 1) + "exit")
        for d in range(len(step.parent) - 1, -1, -1):
            out.append(" " * (d + 1) + "exit")
    out.append("end")
    return "\n".join(out) + "\n", held_back
