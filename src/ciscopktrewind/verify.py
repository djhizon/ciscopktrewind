"""Did the device end up where the snapshot says?

Two independent answers, reported separately:
- exact:    the canonical config text and VLAN table hash to the snapshot's id;
- semantic: the planner finds nothing left to change (IOS may reorder lines that
            don't depend on order, e.g. inside an interface).
"Verified" needs the semantic match AND no rejected commands. The exact flag is
there so the planner never grades its own homework alone: a semantic-only pass is
visible as such.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from .facts import spec_for, unescape_name
from .model import Snapshot, VlanEntry
from .normalize import state_digest
from .plan import plan, to_commands
from .redact import redact

Verification = Literal["verified", "mismatch", "rejected", "unverified"]


@dataclass(frozen=True)
class VerificationResult:
    status: Verification
    exact: bool
    semantic: bool
    residual: tuple[str, ...]          # what's still different, as commands, redacted
    detail: str = ""

    @property
    def verified(self) -> bool:
        return self.status == "verified"


def verify(current_text: str | None, current_vlans: tuple[VlanEntry, ...] | None,
           target: Snapshot, rejected: int = 0) -> VerificationResult:
    """Compare what the device reports now with the target snapshot."""
    if current_text is None:
        return VerificationResult("unverified", False, False, (), "could not read the device back")
    # A snapshot without a VLAN table means "VLANs unknown": compare config only.
    vlans_known = current_vlans is not None and bool(target.vlans)
    if target.vlans:
        exact = vlans_known and state_digest(current_text, current_vlans) == target.id
    else:
        exact = state_digest(current_text, ()) == target.id
    leftover = plan(current_text, target.config_text,
                    current_vlans if vlans_known else None, target.vlans if vlans_known else None)
    residual = tuple(redact(cmd) for _, cmd in to_commands(leftover))
    semantic = not residual
    if rejected:
        status: Verification = "rejected"
        detail = f"{rejected} command(s) rejected by the device"
    elif semantic:
        status, detail = "verified", ("identical" if exact else "same configuration, device ordered some lines differently")
    else:
        status, detail = "mismatch", f"{len(residual)} change(s) still needed"
    if target.vlans and current_vlans is None:
        detail += "; VLAN table could not be read, so VLANs were not checked"
        if status == "verified":
            status = "unverified"
    return VerificationResult(status, exact, semantic, residual, detail)


# --- 0.3: guards and read-back checks for Ops (package G) -----------------------------

_FNV_OFFSET = 0x811C9DC5
_FNV_PRIME = 0x01000193


def fnv1a32(text: str) -> str:
    """FNV-1a 32-bit over the UTF-8 bytes of `text`, as 8 lowercase hex characters.

    THE shared definition: the PT-side JS (transports/pt_js.py, package E) must compute
    exactly this, byte for byte (UTF-8 encode, then for each byte: h ^= b; h *= 16777619
    mod 2**32; start 2166136261). fnv1a32("") == "811c9dc5", fnv1a32("a") == "e40c292c".
    """
    h = _FNV_OFFSET
    for b in text.encode("utf-8"):
        h = ((h ^ b) * _FNV_PRIME) & 0xFFFFFFFF
    return f"{h:08x}"


def config_guard(config_text: str) -> str:
    """The Guard.expect value for "config": fnv1a32 over the RAW running-config text exactly
    as `show running-config` returns it (DeviceState.config_text), not a canonical form, so
    PT's JS hashes the same string it reads without re-implementing normalize.canonical.
    Any byte difference (even a "Current configuration : N bytes" header) counts as stale."""
    return fnv1a32(config_text)


def vlan_text(vlans) -> str:
    """The VLAN table as text for the "vlans" guard: THE shared definition (package E's JS
    must build exactly this). One "<number> <name>\n" line per entry, sorted by number then
    name; every entry the table has (defaults included); "" for an empty table. The guard
    value is fnv1a32(vlan_text(table))."""
    return "".join(f"{v.number} {v.name}\n" for v in sorted(vlans, key=lambda v: (v.number, v.name)))


def fact_label(key: str) -> str:
    """A fact key in plain words (facts.SCHEMA label). Never includes a value."""
    spec = spec_for(key)
    if spec is None:
        return key
    m = re.fullmatch(spec.pattern, key)
    groups = [unescape_name(g) for g in (m.groups() if m else ())]
    try:
        return spec.label.format(*groups)
    except (IndexError, KeyError):
        return spec.label


def _link_ends(d: dict) -> frozenset:
    return frozenset({(d.get("a_key"), d.get("a_port")), (d.get("b_key"), d.get("b_port"))})


def _find_link(topo, ends: frozenset):
    for link in topo.links:
        if _link_ends({"a_key": link.a_key, "a_port": link.a_port,
                       "b_key": link.b_key, "b_port": link.b_port}) == ends:
            return link
    return None


def _find_device(topo, key: str):
    return next((d for d in topo.devices if d.key == key), None)


def topology_facet(change, topo):
    """The part of `topo` that `change` (a topology.TopoChange) is about, comparable with ==.
    Links: the link(s) on the change's ends as (ends, cable) (None = absent). Devices: the
    device record's relevant field (None = device absent)."""
    kind = change.kind
    if kind == "description-changed":
        return topo.description
    if kind.startswith("note-"):
        ref = change.after if kind == "note-added" else change.before
        if kind == "note-removed":
            return tuple(sorted((n.text, round(n.x, 1), round(n.y, 1)) for n in topo.notes))
        note = next((n for n in topo.notes if n.id == ref.get("id")), None)
        return None if note is None else note.text
    if kind.startswith("link-"):
        out = []
        for side in (change.before, change.after):
            if side:
                link = _find_link(topo, _link_ends(side))
                out.append(None if link is None else (link.a_key, link.a_port, link.b_key, link.b_port, link.cable))
        return tuple(out)
    dev = _find_device(topo, change.device_key)
    if dev is None:
        return None
    if kind == "device-renamed":
        return dev.name
    if kind == "device-moved":
        return (round(dev.x, 1), round(dev.y, 1))
    if kind == "device-power":
        return dev.power
    return dev.key                       # device-added / device-removed: present


def topology_reached(change, topo) -> bool:
    """True when `topo` shows the state BEFORE `change` (i.e. undoing it worked):
    link-removed: the link is back with the same ends and cable type; link-added: it's gone;
    link-recabled: the old link with its old type is back; device-added: it's gone;
    device-renamed: the old name is back; device-moved: the old position (0.5 px);
    device-power: the old power state; device-removed: it's back (rewind only); notes and
    the description: the old text is back (a re-added note gets a new id)."""
    kind, before, after = change.kind, change.before, change.after
    if kind == "description-changed":
        return topo.description == before.get("text")
    if kind == "note-added":
        return not any(n.id == after.get("id") for n in topo.notes)
    if kind == "note-removed":            # re-added: a new id, the same text and place
        return any(n.text == before.get("text") and abs(n.x - float(before.get("x", 0))) <= 0.5
                   and abs(n.y - float(before.get("y", 0))) <= 0.5 for n in topo.notes)
    if kind == "note-changed":
        return any(n.id == before.get("id") and n.text == before.get("text") for n in topo.notes)
    if kind in ("link-removed", "link-recabled"):
        link = _find_link(topo, _link_ends(before))
        if link is None or str(link.cable) != str(before.get("cable")):
            return False
        if kind == "link-recabled" and after and _link_ends(after) != _link_ends(before):
            return _find_link(topo, _link_ends(after)) is None
        return True
    if kind == "link-added":
        return _find_link(topo, _link_ends(after)) is None
    dev = _find_device(topo, change.device_key)
    if kind == "device-added":
        return dev is None
    if dev is None:
        return False
    if kind == "device-renamed":
        return dev.name == before.get("name")
    if kind == "device-moved":
        return abs(dev.x - float(before.get("x", 0))) <= 0.5 and abs(dev.y - float(before.get("y", 0))) <= 0.5
    if kind == "device-power":
        return bool(dev.power) == bool(before.get("power"))
    return True                          # device-removed: present again
