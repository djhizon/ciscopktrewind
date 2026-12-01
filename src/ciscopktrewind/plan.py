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
    cur_nodes, tgt_nodes = parse(current).nodes, parse(target).nodes
    if cur_vlans is not None and tgt_vlans is not None:
        # A switch in VTP transparent mode also prints its VLANs as `vlan N` blocks.
        # The VLAN table is the one source for them, so they're never planned twice.
        cur_nodes, tgt_nodes = _without_vlan_blocks(cur_nodes), _without_vlan_blocks(tgt_nodes)
    _global(cur_nodes, tgt_nodes, steps)
    _port_channel_copies(cur_nodes, tgt_nodes, steps)
    if cur_vlans is not None and tgt_vlans is not None:
        _vlans(cur_vlans, tgt_vlans, steps)
    steps.sort(key=_order)                            # stable: keeps order within a phase
    result = RestorePlan(
        steps=tuple(steps),
        base_hash=state_digest(current, cur_vlans or ()),
        target_hash=state_digest(target, tgt_vlans or ()),
    )
    for _, command in to_commands(result):
        if ios.is_dangerous(command):
            raise UnsafePlanError(f"refusing to type {command!r}: not plain configuration")
    return result


def _order(s: Step) -> tuple[int, int, int]:
    """Phase order, plus the few things that must come first or last.

    `ip routing` (and a VTP mode that allows VLAN changes) is typed before anything
    else: routing protocols, static routes and routed ports need it. `no ip routing`
    (and `vtp mode client`, which forbids VLAN changes) is typed after everything
    else. A port leaves its port-channel before any interface changes, and joins
    one after every other setting; a new SVI is added after the VLANs. A
    Port-channel's own changes go before its members' (it copies them to members).
    """
    bucket, sub = 1, 0
    if not s.parent:
        if s.line == "ip routing" or (s.line.startswith("vtp mode ") and s.line != "vtp mode client"):
            bucket = 0
        elif s.line in ("no ip routing", "vtp mode client"):
            bucket = 2
        elif s.phase == 3 and ios.is_svi(s.line):
            sub = 1
    elif s.line == "no channel-group":
        sub = -2
    elif s.phase == 4 and s.line.startswith("channel-group "):
        sub = 1
    elif ios.port_channel(s.parent[0]) is not None:
        sub = -1
    return bucket, s.phase, sub


def _without_vlan_blocks(nodes: Sequence[ConfigNode]) -> tuple[ConfigNode, ...]:
    return tuple(n for n in nodes if not re.match(r"^vlan \d+$", n.text))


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
            steps.append(Step(add_phase, path, text, _new_block(text, b.children), reason="missing"))
        elif ios.is_ordered_block(text):
            if a.children != b.children:
                steps.append(Step(remove_phase, path, "no " + text, reason="rebuild ordered list"))
                steps.append(Step(add_phase, path, text, b.children, reason="rebuild ordered list"))
        else:
            _diff(text, path + (text,), a.children, b.children, steps, 1, 4)

    cur_leaves = [n.text for n in cur if n.text not in cur_boxes and not ios.is_device_managed(parent, n.text)]
    tgt_leaves = [n.text for n in tgt if n.text not in tgt_boxes and not ios.is_device_managed(parent, n.text)]

    if parent is not None and ios.network_lines_are_ordered(parent, [t for t in tgt_leaves if ios.is_network_line(t)]):
        _ordered_networks(path, cur_leaves, tgt_leaves, steps, remove_phase, add_phase)
        cur_leaves = [t for t in cur_leaves if not ios.is_network_line(t)]
        tgt_leaves = [t for t in tgt_leaves if not ios.is_network_line(t)]

    if parent is not None and parent.startswith("interface ") and _port_mode_changes(parent, cur_leaves, tgt_leaves):
        _port(parent, path, cur_leaves, tgt_leaves, steps)
        return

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


def _new_block(text: str, children: tuple[ConfigNode, ...]) -> tuple[ConfigNode, ...]:
    """A new interface's lines in a typeable order; a new SVI is brought up explicitly
    when the target has it up (whether IOS creates SVIs shut down varies by platform)."""
    if not text.startswith("interface "):
        return children
    if ios.is_svi(text) or ios.port_channel(text) is not None:
        # a new SVI or Port-channel has no address yet: `no ip address` would remove nothing
        children = tuple(c for c in children
                         if not ios.is_device_managed(text, c.text) and c.text != "no ip address")
    if any(ios.interface_rank(c.text) in (0, 1, 4) for c in children):   # only when order matters
        children = tuple(sorted(children, key=lambda c: ios.interface_rank(c.text)))
    if ios.is_svi(text) and not any(c.text == "shutdown" for c in children):
        children = children + (ConfigNode("no shutdown"),)
    return children


_PORT_KEYS = (ios.ROUTED_TOGGLE_KEY, ios.MODE_KEY, ios.ENCAP_KEY, ios.CHANNEL_KEY)


def _split_port(parent: str, leaves: Sequence[str]) -> tuple[dict[str, str], list[str]]:
    """(settings by key, the trunk allowed-VLAN lines as one list)."""
    return (_by_key(parent, [t for t in leaves if not ios.is_allowed_vlan_line(t)]),
            [t for t in leaves if ios.is_allowed_vlan_line(t)])


def _port_mode_changes(parent: str, cur: Sequence[str], tgt: Sequence[str]) -> bool:
    """True when the port's L2/L3 mode, trunk encapsulation, allowed VLANs or
    port-channel differ, or its switchport mode changes to or from trunk. Other
    changes (an access port's VLAN or mode, as on a 2960) keep the 0.2 diff."""
    (ck, cg), (tk, tg) = _split_port(parent, cur), _split_port(parent, tgt)
    if cg != tg or any(ck.get(k) != tk.get(k) for k in _PORT_KEYS if k != ios.MODE_KEY):
        return True
    modes = (ck.get(ios.MODE_KEY), tk.get(ios.MODE_KEY))
    return modes[0] != modes[1] and any(m is not None and m.endswith(" trunk") for m in modes)


def _port(parent: str, path: tuple[str, ...], cur: Sequence[str], tgt: Sequence[str], steps: list[Step]) -> None:
    """A switch port whose mode changes. Order (all inside the interface):
    leave the port-channel; remove settings the target lacks while the old mode still
    accepts them; switchport mode before trunk encapsulation is removed, trunk
    encapsulation before `switchport mode trunk`; `no switchport`/`switchport`, then
    every target setting again (IOS drops the old mode's settings); join last."""
    (ck, cg), (tk, tg) = _split_port(parent, cur), _split_port(parent, tgt)
    toggled = ios.is_routed(ck.values()) != ios.is_routed(tk.values())
    out: list[tuple[int, str, str]] = []

    def remove(key: str, why: str) -> None:
        undo = ios.negate(parent, ck[key])
        if undo is not None:
            out.append((1, undo, why))

    left = ios.CHANNEL_KEY in ck and (toggled or ck[ios.CHANNEL_KEY] != tk.get(ios.CHANNEL_KEY))
    if left:
        out.append((1, "no channel-group", "leave the port-channel before changing the port"))
    for key in ck:
        if key not in _PORT_KEYS and key not in tk:
            remove(key, f"remove {key}")

    if toggled:
        if ios.MODE_KEY in ck and ios.MODE_KEY not in tk:
            remove(ios.MODE_KEY, "remove switchport mode")
        if cg and not tg:
            out.append((1, "no switchport trunk allowed vlan", "remove allowed VLANs"))
        if ios.ENCAP_KEY in ck and ios.ENCAP_KEY not in tk:
            remove(ios.ENCAP_KEY, "remove trunk encapsulation after the mode")
        routed = ios.is_routed(tk.values())
        out.append((1, "no switchport" if routed else "switchport",
                    "make it a routed port" if routed else "make it a switchport"))
        # the mode change leaves the port without an address: `no ip address` would remove nothing
        again = [t for t in tgt if ios.setting_key(parent, t) != ios.ROUTED_TOGGLE_KEY and t != "no ip address"]
        for line in sorted(again, key=ios.interface_rank):
            out.append((4, line, "set again after the mode change"))
    else:
        enc_c, enc_t = ck.get(ios.ENCAP_KEY), tk.get(ios.ENCAP_KEY)
        if enc_t is not None and enc_c != enc_t:
            out.append((1, enc_t, "trunk encapsulation before switchport mode"))
        if ck.get(ios.MODE_KEY) != tk.get(ios.MODE_KEY):
            if ios.MODE_KEY in tk:
                out.append((1, tk[ios.MODE_KEY], "set switchport mode"))
            else:
                remove(ios.MODE_KEY, "remove switchport mode")
        if enc_c is not None and enc_t is None:
            remove(ios.ENCAP_KEY, "remove trunk encapsulation after the mode")
        if cg != tg:
            if tg:
                out.extend((4, line, "retype allowed VLANs") for line in tg)
            else:
                out.append((1, "no switchport trunk allowed vlan", "remove allowed VLANs"))
        for key, line in tk.items():
            if key not in _PORT_KEYS and ck.get(key) != line:
                out.append((4, line, f"set {key}"))
        if ios.CHANNEL_KEY in tk and (left or ck.get(ios.CHANNEL_KEY) != tk[ios.CHANNEL_KEY]):
            out.append((4, tk[ios.CHANNEL_KEY], "join the port-channel last"))
    steps.extend(Step(phase, path, line, reason=why) for phase, line, why in out)


def _port_channel_copies(cur: Sequence[ConfigNode], tgt: Sequence[ConfigNode], steps: list[Step]) -> None:
    """Settings typed on `interface Port-channelN` are copied to the ports that stay in
    the channel (spike S15). Those members' own steps for the copied settings are
    replaced by steps typed after the Port-channel's, from what it gave them to their
    own target values, so a member that differs from its Port-channel keeps its value."""
    cur_if = {n.text: [c.text for c in n.children] for n in cur if n.text.startswith("interface ")}
    tgt_if = {n.text: [c.text for c in n.children] for n in tgt if n.text.startswith("interface ")}
    for po, po_lines in tgt_if.items():
        num = ios.port_channel(po)
        if num is None or po not in cur_if:
            continue
        copied = {ios.copy_key(po, s.line) for s in steps if s.parent == (po,)} - {None}
        if not copied:
            continue
        handled = set(copied)
        if handled & {ios.MODE_KEY, ios.ENCAP_KEY}:
            handled |= {ios.MODE_KEY, ios.ENCAP_KEY}    # trunk mode and encapsulation depend on each other
        for name, lines in tgt_if.items():
            before = cur_if.get(name, [])
            joined = [t for t in lines if t.startswith(f"channel-group {num} ")]
            if not joined or joined != [t for t in before if t.startswith("channel-group ")] \
                    or ios.is_routed(lines) != ios.is_routed(before):
                continue                       # not in the channel throughout the plan
            steps[:] = [s for s in steps if not (s.parent == (name,) and ios.copy_key(name, s.line) in handled)]
            steps.extend(Step(4, (name,), line, reason="member differs from its Port-channel")
                         for line in _member_fix(name, po, po_lines, before, lines, copied, handled))


def _member_fix(name: str, po: str, po_lines: list[str], before: list[str], lines: list[str],
                copied: set[str], handled: set[str]) -> list[str]:
    """From what the member has after the Port-channel's copies (the Port-channel's
    value for copied settings, its own old value otherwise) to its target value."""
    (pk, pg), (ck, cg), (mk, mg) = _split_port(po, po_lines), _split_port(name, before), _split_port(name, lines)
    early, mid, late, rest = [], [], [], []
    for key in ios.COPIED_TO_MEMBERS:
        if key not in handled:
            continue
        if key == "switchport trunk allowed vlan":
            has = pg if key in copied else cg
            if mg != has:
                rest.extend(mg or ["no switchport trunk allowed vlan"])
            continue
        want, got = mk.get(key), (pk if key in copied else ck).get(key)
        if want == got:
            continue
        undo = None if want is not None or got is None else ios.negate(name, got)
        line = want if want is not None else undo
        if line is None:
            continue
        if key == ios.ENCAP_KEY:
            (early if want is not None else late).append(line)
        elif key == ios.MODE_KEY:
            mid.append(line)
        else:
            rest.append(line)
    return early + mid + late + rest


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
