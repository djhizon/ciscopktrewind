"""Restore planning: the steps that take a device from its current state to a snapshot.

Pure functions. `plan` compares two configs (and optionally their VLAN tables)
with the rules in rules/ios.py; `to_commands` turns the plan into what gets typed,
as (mode, command) pairs for `device.enterCommand`: "global" resets to global
config, "" stays in the sub-mode the previous line opened (spike 1/2 findings).
A plan never contains `end`: on PT it prints %SYS-5-CONFIG_I into the console of
a student who may be typing (spike 2).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from .model import ConfigNode, RestorePlan, Step, VlanEntry
from .normalize import state_digest
from .parse import parse
from .rules import ios


class UnsafePlanError(ValueError):
    """The plan would contain a command that isn't plain configuration."""


def plan(
    current: str,
    target: str,
    current_vlans: Iterable[VlanEntry] | None = None,
    target_vlans: Iterable[VlanEntry] | None = None,
) -> RestorePlan:
    cur_vlans = None if current_vlans is None else tuple(current_vlans)
    tgt_vlans = None if target_vlans is None else tuple(target_vlans)
    steps: list[Step] = []
    _global(parse(current).nodes, parse(target).nodes, steps)
    if cur_vlans is not None and tgt_vlans is not None:
        _vlans(cur_vlans, tgt_vlans, steps)
    steps.sort(key=lambda s: s.phase)                 # stable: keeps order within a phase
    result = RestorePlan(
        steps=tuple(steps),
        base_hash=state_digest(current, cur_vlans or ()),
        target_hash=state_digest(target, tgt_vlans or ()),
    )
    for _, command in to_commands(result):
        if ios.is_dangerous(command):
            raise UnsafePlanError(f"refusing to type {command!r}: not plain configuration")
    return result


def diff_is_empty(current: str, target: str, current_vlans=None, target_vlans=None) -> bool:
    """True when the two states mean the same configuration."""
    return not plan(current, target, current_vlans, target_vlans).steps


# ---------------------------------------------------------------------------


def _global(cur: Sequence[ConfigNode], tgt: Sequence[ConfigNode], steps: list[Step]) -> None:
    cur_acl, tgt_acl = _numbered_acls(cur), _numbered_acls(tgt)
    for num in _ordered_union(cur_acl, tgt_acl):
        a, b = cur_acl.get(num, []), tgt_acl.get(num, [])
        if a == b:
            continue
        if a:
            # `no access-list N <line>` deletes the WHOLE list on IOS (spike 1), and a
            # re-added line goes to the end. So any change rebuilds the list.
            steps.append(Step(2, (), f"no access-list {num}", reason="rebuild ordered ACL"))
        steps.extend(Step(3, (), line, reason="rebuild ordered ACL") for line in b)

    rest_cur = [n for n in cur if ios.numbered_acl(n.text) is None]
    rest_tgt = [n for n in tgt if ios.numbered_acl(n.text) is None]
    _diff(None, (), rest_cur, rest_tgt, steps, remove_phase=2, add_phase=3)


def _diff(parent: str | None, path: tuple[str, ...], cur: Sequence[ConfigNode],
          tgt: Sequence[ConfigNode], steps: list[Step], remove_phase: int, add_phase: int) -> None:
    """Steps that turn the children `cur` into `tgt` under `path`."""
    cur_boxes = {n.text: n for n in cur if ios.is_container(n.text, bool(n.children))}
    tgt_boxes = {n.text: n for n in tgt if ios.is_container(n.text, bool(n.children))}

    for text in _ordered_union(cur_boxes, tgt_boxes):
        a, b = cur_boxes.get(text), tgt_boxes.get(text)
        if b is None:
            if ios.is_deletable(text):
                steps.append(Step(remove_phase, path, "no " + text, reason="not in snapshot"))
            else:
                _diff(text, path + (text,), a.children, (), steps, 1, 4)
        elif a is None:
            steps.append(Step(add_phase, path, text, b.children, reason="missing"))
        elif ios.is_ordered_block(text):
            if a.children != b.children:
                steps.append(Step(remove_phase, path, "no " + text, reason="rebuild ordered list"))
                steps.append(Step(add_phase, path, text, b.children, reason="rebuild ordered list"))
        else:
            _diff(text, path + (text,), a.children, b.children, steps, 1, 4)

    cur_leaves = [n.text for n in cur if n.text not in cur_boxes]
    tgt_leaves = [n.text for n in tgt if n.text not in tgt_boxes]

    if parent is not None and ios.network_lines_are_ordered(parent, [t for t in tgt_leaves if ios.is_network_line(t)]):
        _ordered_networks(path, cur_leaves, tgt_leaves, steps, remove_phase, add_phase)
        cur_leaves = [t for t in cur_leaves if not ios.is_network_line(t)]
        tgt_leaves = [t for t in tgt_leaves if not ios.is_network_line(t)]

    cur_by_key = _by_key(parent, cur_leaves)
    tgt_by_key = _by_key(parent, tgt_leaves)
    for key in _ordered_union(cur_by_key, tgt_by_key):
        a, b = cur_by_key.get(key), tgt_by_key.get(key)
        if b is None:
            undo = ios.negate(parent, a)
            if undo is not None:
                steps.append(Step(remove_phase, path, undo, reason=f"remove {key}"))
        elif a != b:
            steps.append(Step(add_phase, path, b, reason=f"set {key}"))


def _ordered_networks(path, cur, tgt, steps, remove_phase, add_phase) -> None:
    """Keep the longest leading run of the target's networks that the device already
    has in that order; remove the rest and re-add the target's remainder after it."""
    cur_n = [t for t in cur if ios.is_network_line(t)]
    tgt_n = [t for t in tgt if ios.is_network_line(t)]
    kept, pos = 0, 0
    keep_at: list[int] = []
    for want in tgt_n:
        try:
            pos = cur_n.index(want, pos)
        except ValueError:
            break
        keep_at.append(pos)
        pos += 1
        kept += 1
    for i, line in enumerate(cur_n):
        if i not in keep_at:
            steps.append(Step(remove_phase, path, "no " + line, reason="reorder overlapping networks"))
    steps.extend(Step(add_phase, path, line, reason="reorder overlapping networks") for line in tgt_n[kept:])


def _vlans(cur: Sequence[VlanEntry], tgt: Sequence[VlanEntry], steps: list[Step]) -> None:
    a = {v.number: v.name for v in cur if v.number not in ios.DEFAULT_VLANS}
    b = {v.number: v.name for v in tgt if v.number not in ios.DEFAULT_VLANS}
    for num in sorted(set(a) | set(b)):
        if num not in b:
            steps.append(Step(2, (), f"no vlan {num}", reason="not in snapshot"))   # after ports leave it
        elif a.get(num) != b[num]:
            steps.append(Step(3, (), f"vlan {num}", (ConfigNode(f"name {b[num]}"),),
                              reason="missing or renamed VLAN"))                 # before ports join it


def _numbered_acls(nodes: Sequence[ConfigNode]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for n in nodes:
        num = ios.numbered_acl(n.text)
        if num is not None:
            out.setdefault(num, []).append(n.text)
    return out


def _by_key(parent: str | None, leaves: Sequence[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in leaves:
        out.setdefault(ios.setting_key(parent, line), line)
    return out


def _ordered_union(a: dict, b: dict) -> list:
    return list(a) + [k for k in b if k not in a]


# ---------------------------------------------------------------------------
# Typing the plan
# ---------------------------------------------------------------------------

_DISPLAY_BANNER = re.compile(r"^(banner \S+ )\^C(.*)\^C$", re.DOTALL)
_SAFE_DELIMITERS = "#%@~&$|*+="


def to_commands(p: RestorePlan) -> list[tuple[str, str]]:
    """(mode, command) pairs. Each step re-enters its parents from global config,
    so a step never depends on the mode the previous one left behind."""
    out: list[tuple[str, str]] = []
    for step in p.steps:
        for depth, container in enumerate(step.parent):
            out.append(("global" if depth == 0 else "", container))
        out.append(("global" if not step.parent else "", typeable(step.line)))
        _block(step.children, out)
    return out


def _block(children: Sequence[ConfigNode], out: list[tuple[str, str]]) -> None:
    for child in children:
        out.append(("", typeable(child.text)))
        if child.children:
            _block(child.children, out)
            out.append(("", "exit"))       # back to the parent sub-mode: PT won't fall back on its own


def typeable(line: str) -> str:
    """IOS prints banners with ^C, but typing ^C makes PT take "^" as the delimiter
    and garble the text. Retype with a character the banner doesn't contain."""
    m = _DISPLAY_BANNER.match(line)
    if not m:
        return line
    head, body = m.groups()
    delim = next((c for c in _SAFE_DELIMITERS if c not in body), None)
    if delim is None:
        raise UnsafePlanError(f"no safe delimiter for banner {head.strip()!r}")
    return f"{head}{delim}{body}{delim}"
