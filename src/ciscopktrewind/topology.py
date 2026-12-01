"""The lab's canvas: which devices exist and how they're cabled (0.3, package D).

Pure: diff two Topology reads (transports.Topology), describe each change in one line,
and build the Ops that undo it. Devices and links are identified by device KEY, so a
renamed device is one "renamed" change, never "removed + added + re-cabled".

Undo rules (plan-v03.md): cable unplugged -> re-create (same ports, same cable type;
refused if a port is now taken or a device is gone); cable plugged -> delete; cable type
changed -> delete then create; device added -> remove (only after asking; its cables go
too); device deleted -> rewind only; renamed -> rename back (refused if the old name is
taken); moved -> move back (bare `undo` skips moves); power off -> power on.
Canvas notes (S14): added -> remove; removed -> add again (same text and position; PT gives
it a new id); text changed -> change back. Network description changed -> set back.
Cable types (S14): a link created with console enum 8108 reads back as "8102"; createLink
with 8102 fails. So re-creating a link read as "8102" must use 8108 (CABLE_CREATE_ENUM).

Shapes of `TopoChange.before` / `.after` (JSON-able, stored on the timeline):
  device-*   {"key", "name", "model", "serial", "type", "x", "y", "power", "weak_key"};
             device-removed's `before` also has "links": the cables that went with it
             (they are not reported as separate link-removed changes).
             "ambiguous": True when several serial-less devices share the name and model
             (never paired: reported as removed + added, undo refused).
  link-*     {"a_key", "a_name", "a_port", "a_weak", "b_key", "b_name", "b_port", "b_weak", "cable"}
             with the ends sorted by (key, port); names are the names at that time.
  note-*     {"id", "text", "x", "y"} (device_key ""); description-changed {"text"}.
Changes are listed devices removed, links removed, devices added, links added, recabled,
renamed, power, moved, notes removed, notes added, notes changed, description; undo them in
reverse order. A note that only moved is not a change, and a note that vanished while one
with the same text appeared (PT renumbers a re-added note) is the same note.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from typing import Literal

from .ops import Guard, Op
from .redact import redact
from .transports import TopoDevice, TopoNote, Topology

TopoKind = Literal["link-added", "link-removed", "link-recabled", "device-added", "device-removed",
                   "device-renamed", "device-moved", "device-power",
                   "note-added", "note-removed", "note-changed", "description-changed"]


# Cable type as read (getConnectionType) -> enum to pass to createLink. Measured S14 (PT 9.0.0):
# straight 8100 -> 8100, cross 8101 -> 8101, console reads 8102 but is created with 8108.
# Types not listed are created with the same number (unproven: the lead proves each on PT).
CABLE_CREATE_ENUM = {"8100": 8100, "8101": 8101, "8102": 8108}


@dataclass(frozen=True)
class TopoChange:
    kind: TopoKind
    device_key: str                  # for links: the a_key end
    before: dict                     # JSON-able: what it was (empty for added)
    after: dict                      # JSON-able: what it is (empty for removed)


# -- helpers -----------------------------------------------------------------

# PT connection types (getConnectionType() as text; the cable enum list in script-engine-api.md).
CABLE_NAMES = {
    "8100": "straight", "8101": "cross-over", "8102": "console", "8103": "fiber",
    "8104": "phone", "8105": "cable-modem", "8106": "serial", "8107": "auto",
    "8108": "console", "8109": "wireless", "8110": "coaxial", "8111": "octal",
    "8112": "cellular", "8113": "usb", "8114": "custom I/O",
}

_ORDER = ("device-removed", "link-removed", "device-added", "link-added", "link-recabled",
          "device-renamed", "device-power", "device-moved",
          "note-removed", "note-added", "note-changed", "description-changed")


def cable_name(cable) -> str:
    text = str(cable).strip()
    return CABLE_NAMES.get(text, f"type {text}")


def _dev(d: TopoDevice, ambiguous: set | frozenset = frozenset()) -> dict:
    out = {"key": d.key, "name": d.name, "model": d.model, "serial": d.serial, "type": d.type,
           "x": d.x, "y": d.y, "power": d.power, "weak_key": d.weak_key}
    if d.weak_key and (d.name, d.model) in ambiguous:
        out["ambiguous"] = True      # several serial-less devices share this name and model
    return out


def _note(n: TopoNote) -> dict:
    return {"id": n.id, "text": n.text, "x": n.x, "y": n.y}


def _create_enum(cable):
    """The enum createLink needs for a cable read as `cable` (None: unknown, not a number)."""
    text = str(cable).strip()
    if text in CABLE_CREATE_ENUM:
        return CABLE_CREATE_ENUM[text]
    return int(text) if text.isdigit() else None


def _ends(a_key: str, a_port: str, b_key: str, b_port: str) -> tuple[tuple[str, str], tuple[str, str]]:
    one, two = sorted(((a_key, a_port), (b_key, b_port)))
    return one, two


def _link(ends, cable: str, by_key: dict[str, TopoDevice]) -> dict:
    (ak, ap), (bk, bp) = ends
    a, b = by_key.get(ak), by_key.get(bk)
    return {"a_key": ak, "a_name": a.name if a else "", "a_port": ap, "a_weak": bool(a and a.weak_key),
            "b_key": bk, "b_name": b.name if b else "", "b_port": bp, "b_weak": bool(b and b.weak_key),
            "cable": str(cable)}


def _match(before: Topology, after: Topology):
    """Pair devices: strong keys by key; weak keys by name AND model, only when exactly one
    device on each side has that name and model. Returns (after key -> before key for every
    matched device, removed, added, ambiguous (name, model) pairs that can't be told apart)."""
    b_strong = {d.key: d for d in before.devices if not d.weak_key}
    a_strong = {d.key: d for d in after.devices if not d.weak_key}
    pairs = {k: k for k in a_strong if k in b_strong}
    removed = [d for k, d in b_strong.items() if k not in a_strong]
    added = [d for k, d in a_strong.items() if k not in b_strong]

    def weak(t: Topology) -> dict[tuple[str, str], list[TopoDevice]]:
        out: dict[tuple[str, str], list[TopoDevice]] = {}
        for d in t.devices:
            if d.weak_key:
                out.setdefault((d.name, d.model), []).append(d)
        return out

    b_weak, a_weak = weak(before), weak(after)
    ambiguous = {nm for nm, ds in list(b_weak.items()) + list(a_weak.items()) if len(ds) > 1}
    for nm, ds in a_weak.items():
        if nm in b_weak and nm not in ambiguous:
            pairs[ds[0].key] = b_weak[nm][0].key
        else:
            added.extend(ds)
    for nm, ds in b_weak.items():
        if nm not in a_weak or nm in ambiguous:
            removed.extend(ds)
    return pairs, removed, added, ambiguous


def _pair_renumbered_notes(gone: list[TopoNote], new: list[TopoNote]) -> tuple[list[TopoNote], list[TopoNote]]:
    """PT gives a re-added note a new id (S14), so a note that vanished and a note that
    appeared with the same text are the same note: no change. Text decides; position (which
    PT reads back oddly) only breaks ties: exact x,y pairs first, then in id order."""
    gone, new = list(gone), list(new)
    for exact in (True, False):
        for g in list(gone):
            hit = next((n for n in new if n.text == g.text and (not exact or (n.x, n.y) == (g.x, g.y))), None)
            if hit is not None:
                gone.remove(g)
                new.remove(hit)
    return gone, new


def _sort_key(c: TopoChange):
    return (_ORDER.index(c.kind), c.device_key,
            json.dumps(c.before, sort_keys=True), json.dumps(c.after, sort_keys=True))


# -- the four functions --------------------------------------------------------

def diff(before: Topology, after: Topology) -> tuple[TopoChange, ...]:
    """Changes from `before` to `after`. Weak-keyed devices (no serial) are compared by name and
    their changes are marked rewind-only by `inverse_ops`."""
    pairs, removed, added, ambiguous = _match(before, after)
    b_by = {d.key: d for d in before.devices}
    a_by = {d.key: d for d in after.devices}
    removed_keys = {d.key for d in removed}
    out: list[TopoChange] = []

    b_links = {_ends(lk.a_key, lk.a_port, lk.b_key, lk.b_port): lk.cable for lk in before.links}
    a_links: dict = {}           # ends in before-keys -> (ends in after-keys, cable)
    for lk in after.links:
        own = _ends(lk.a_key, lk.a_port, lk.b_key, lk.b_port)
        as_before = _ends(pairs.get(lk.a_key, lk.a_key), lk.a_port, pairs.get(lk.b_key, lk.b_key), lk.b_port)
        a_links[as_before] = (own, lk.cable)

    for d in removed:
        gone = [_link(e, c, b_by) for e, c in sorted(b_links.items()) if d.key in (e[0][0], e[1][0])]
        out.append(TopoChange("device-removed", d.key, {**_dev(d, ambiguous), "links": gone}, {}))
    for e, cable in b_links.items():
        if e in a_links:
            own, new_cable = a_links[e]
            if str(new_cable) != str(cable):
                out.append(TopoChange("link-recabled", own[0][0], _link(e, cable, b_by), _link(own, new_cable, a_by)))
        elif e[0][0] not in removed_keys and e[1][0] not in removed_keys:
            out.append(TopoChange("link-removed", e[0][0], _link(e, cable, b_by), {}))
    for d in added:
        out.append(TopoChange("device-added", d.key, {}, _dev(d, ambiguous)))
    for e, (own, cable) in a_links.items():
        if e not in b_links:
            out.append(TopoChange("link-added", own[0][0], {}, _link(own, cable, a_by)))
    for a_key, b_key in pairs.items():
        old, new = b_by[b_key], a_by[a_key]
        was, now = _dev(old), _dev(new)
        if old.name != new.name:
            out.append(TopoChange("device-renamed", a_key, was, now))
        if old.power != new.power:
            out.append(TopoChange("device-power", a_key, was, now))
        if old.x != new.x or old.y != new.y:
            out.append(TopoChange("device-moved", a_key, was, now))

    b_notes = {n.id: n for n in before.notes}
    a_notes = {n.id: n for n in after.notes}
    gone = [n for nid, n in sorted(b_notes.items()) if nid not in a_notes]
    new = [n for nid, n in sorted(a_notes.items()) if nid not in b_notes]
    gone, new = _pair_renumbered_notes(gone, new)
    for n in gone:
        out.append(TopoChange("note-removed", "", _note(n), {}))
    for nid, n in b_notes.items():
        if nid in a_notes and a_notes[nid].text != n.text:
            out.append(TopoChange("note-changed", "", _note(n), _note(a_notes[nid])))
    for n in new:
        out.append(TopoChange("note-added", "", {}, _note(n)))
    if before.description is not None and after.description is not None \
            and before.description != after.description:
        out.append(TopoChange("description-changed", "", {"text": before.description},
                              {"text": after.description}))
    return tuple(sorted(out, key=_sort_key))


# Words after which a note's text is hidden even if redact() let it through ("enable secret: class").
_SENSITIVE = re.compile(r"(?i)\b(password|passwd|passwords|pwd|secret|secrets|pass|key|pin)\b")


def _safe_note_text(text) -> str:
    """A note's text for a one-line message: redacted line by line, then fail-closed, on one line.
    Topology documents keep the raw text (it's needed to put a removed note back)."""
    lines = [redact(line) for line in str(text).splitlines()]
    flat = " ".join(" ".join(lines).split())
    hit = _SENSITIVE.search(flat)
    if hit:
        flat = flat[:hit.end()] + " <redacted>"
    return flat


def _name(d: dict) -> str:
    return d.get("name") or d.get("model") or "a device"


def _cable_text(d: dict) -> str:
    return f"cable {d.get('a_name') or 'a device'} {d.get('a_port', '')} - {d.get('b_name') or 'a device'} {d.get('b_port', '')}"


def describe(change: TopoChange) -> str:
    """One plain line, e.g. "cable PC1 FastEthernet0 - SW1 FastEthernet0/3 unplugged",
    "PC1 renamed to Lab-PC", "PC9 (PC-PT) added", "SRV1 moved"."""
    k, b, a = change.kind, change.before, change.after
    if k == "link-removed":
        return f"{_cable_text(b)} unplugged"
    if k == "link-added":
        return f"{_cable_text(a)} plugged in"
    if k == "link-recabled":
        return f"{_cable_text(a)} changed from {cable_name(b.get('cable', ''))} to {cable_name(a.get('cable', ''))}"
    if k == "device-added":
        return f"{_name(a)} ({a.get('model', '')}) added" if a.get("model") else f"{_name(a)} added"
    if k == "device-removed":
        return f"{_name(b)} removed"
    if k == "device-renamed":
        return f"{_name(b)} renamed to {_name(a)}"
    if k == "device-moved":
        return f"{_name(a)} moved"
    if k == "note-added":
        return f"note added: {_safe_note_text(a.get('text', ''))[:40]}"
    if k == "note-removed":
        return "note removed"
    if k == "note-changed":
        return "note text changed"
    if k == "description-changed":
        return "lab description changed"
    if k == "device-power":
        return f"{_name(a)} powered {'on' if a.get('power') else 'off'}"
    return f"{_name(a or b)}: {k}"


def coalesce_moves(changes: tuple[TopoChange, ...], previous_open_move: TopoChange | None) -> tuple[TopoChange, ...]:
    """Dragging produces many positions: merge consecutive moves of one device into one change
    whose `before` is the first position (so undo puts it back where it started)."""
    start: dict[str, dict] = {}
    if previous_open_move is not None and previous_open_move.kind == "device-moved":
        start[previous_open_move.device_key] = previous_open_move.before
    out: list[TopoChange] = []
    at: dict[str, int] = {}
    for c in changes:
        if c.kind != "device-moved":
            out.append(c)
            continue
        if c.device_key in at:
            i = at[c.device_key]
            out[i] = TopoChange("device-moved", c.device_key, out[i].before, c.after)
            continue
        if c.device_key in start:
            c = TopoChange("device-moved", c.device_key, start[c.device_key], c.after)
        at[c.device_key] = len(out)
        out.append(c)
    return tuple(out)


def _op(kind, d: TopoDevice, args: dict, expect=()) -> Op:
    return Op(op_id=uuid.uuid4().hex, kind=kind, device_key=d.key, device_name=d.name, args=args,
              guard=Guard(serial=d.serial, expect=tuple(expect)))


def _link_free(lk: dict, dev_b: TopoDevice) -> list:
    """Guard for re-creating a cable: both ports free (b by its CURRENT name)."""
    return [("link:" + lk["a_port"], ""), (f"peer_link:{dev_b.name}:{lk['b_port']}", "")]


def _linked_to(lk: dict, dev_b: TopoDevice) -> list:
    """Guard for deleting a cable: a_port is still linked to exactly b's port (b by CURRENT name),
    so a cable the student swapped in since is never the one deleted."""
    return [("link:" + lk["a_port"], f"{dev_b.name}:{lk['b_port']}")]


def _find_link(current: Topology, ends):
    for lk in current.links:
        if _ends(lk.a_key, lk.a_port, lk.b_key, lk.b_port) == ends:
            return lk
    return None


def inverse_ops(change: TopoChange, current: Topology) -> tuple[tuple[Op, ...], str]:
    """(ops that undo `change` on the current canvas, refusal reason or ""). Refuses (no ops)
    for device-removed (rewind only), weak keys, a port now taken, a device gone, an old name
    now used by another device. Every op is guarded by the device serial.

    ((), "") means there is nothing to do: the canvas already matches `before`."""
    k, b, a = change.kind, change.before, change.after
    for side in (b, a):
        if side.get("ambiguous"):
            return (), (f"there are several {side.get('model') or 'devices'} named {_name(side)} without a "
                        "serial number, so it can't tell which one changed; use rewind")
    if k == "device-removed":
        return (), "a deleted device can only come back with rewind"
    if k.startswith("note-") or k == "description-changed":
        return _inverse_canvas(change, current)
    for side in (b, a):
        if side.get("weak_key"):
            return (), f"{_name(side)} has no serial number, so this change can only be undone with rewind"
        for end in ("a", "b"):
            if side.get(f"{end}_weak"):
                return (), (f"{side.get(f'{end}_name') or 'a device'} has no serial number, "
                            "so this change can only be undone with rewind")
    cur = {d.key: d for d in current.devices}

    if k in ("link-removed", "link-added", "link-recabled"):
        lk = b if k == "link-removed" else a
        dev_a, dev_b = cur.get(lk["a_key"]), cur.get(lk["b_key"])
        if dev_a is None or dev_b is None:
            end = "a" if dev_a is None else "b"
            return (), f"{lk.get(end + '_name') or 'a device'} is no longer on the canvas"
        ends = _ends(lk["a_key"], lk["a_port"], lk["b_key"], lk["b_port"])
        enum = _create_enum(b.get("cable", ""))
        now = _find_link(current, ends)
        if k == "link-removed":
            if now is not None:
                return ((), "") if str(now.cable) == str(b["cable"]) else \
                    ((), f"{_cable_text(_link(ends, now.cable, cur))} is plugged in again with another cable type")
            for key, port, dev in ((lk["a_key"], lk["a_port"], dev_a), (lk["b_key"], lk["b_port"], dev_b)):
                for other in current.links:
                    if (key, port) in ((other.a_key, other.a_port), (other.b_key, other.b_port)):
                        return (), f"port {port} on {dev.name} is in use now"
            if enum is None:
                return (), f"a cable of {cable_name(b['cable'])} can't be plugged back in; use rewind"
            return (_op("link_create", dev_a, {"a_port": lk["a_port"], "b_key": dev_b.key, "b_name": dev_b.name, "b_serial": dev_b.serial,
                                               "b_port": lk["b_port"], "cable": enum},
                        _link_free(lk, dev_b)),), ""
        if now is None:
            return (), f"{_cable_text(_link(ends, '', cur))} is no longer plugged in"
        if k == "link-added":
            return (_op("link_delete", dev_a, {"a_port": lk["a_port"]}, _linked_to(lk, dev_b)),), ""
        # link-recabled
        if str(now.cable) == str(b["cable"]):
            return (), ""
        if enum is None:
            return (), f"a cable of {cable_name(b['cable'])} can't be plugged back in; use rewind"
        return (_op("link_delete", dev_a, {"a_port": lk["a_port"]}, _linked_to(lk, dev_b)),
                _op("link_create", dev_a, {"a_port": lk["a_port"], "b_key": dev_b.key, "b_name": dev_b.name, "b_serial": dev_b.serial,
                                           "b_port": lk["b_port"], "cable": enum},
                    _link_free(lk, dev_b))), ""

    info = a if k == "device-added" else b
    dev = cur.get(change.device_key) or cur.get(info.get("key", ""))
    if dev is None:
        if k == "device-added":
            return (), f"{_name(a)} is already gone"
        return (), f"{_name(a or b)} is no longer on the canvas"

    if k == "device-added":
        cables = [{"a_name": cur[x.a_key].name if x.a_key in cur else "", "a_port": x.a_port,
                   "b_name": cur[x.b_key].name if x.b_key in cur else "", "b_port": x.b_port,
                   "cable": str(x.cable)}
                  for x in current.links if dev.key in (x.a_key, x.b_key)]
        return (_op("device_remove", dev, {"cables": cables}),), ""
    if k == "device-renamed":
        old = b["name"]
        if dev.name == old:
            return (), ""
        if any(o.name == old and o.key != dev.key for o in current.devices):
            return (), f"the name {old} is now used by another device"
        return (_op("device_rename", dev, {"new_name": old}, [("name_free:" + old, True)]),), ""
    if k == "device-moved":
        if (dev.x, dev.y) == (b["x"], b["y"]):
            return (), ""
        return (_op("device_move", dev, {"x": b["x"], "y": b["y"]}),), ""
    if k == "device-power":
        if dev.power == b["power"]:
            return (), ""
        return (_op("device_power", dev, {"on": bool(b["power"])}),), ""
    return (), f"don't know how to undo {k}"


def _canvas_op(kind, args: dict, expect=()) -> Op:
    return Op(op_id=uuid.uuid4().hex, kind=kind, device_key="", device_name="", args=args,
              guard=Guard(expect=tuple(expect)))


def _inverse_canvas(change: TopoChange, current: Topology) -> tuple[tuple[Op, ...], str]:
    """Notes and the network description (no device, so no serial guard)."""
    k, b, a = change.kind, change.before, change.after
    notes = {n.id: n for n in current.notes}
    if k == "note-added":
        if a.get("id") not in notes:
            return (), "that note is already gone"
        return (_canvas_op("note_remove", {"note_id": a["id"]}, [("note:" + a["id"], notes[a["id"]].text)]),), ""
    if k == "note-removed":
        # Text only: PT reads note positions back oddly (S14), so x,y can't confirm it.
        if any(n.text == b["text"] for n in current.notes):
            return (), ""
        return (_canvas_op("note_add", {"text": b["text"], "x": b["x"], "y": b["y"]}),), ""
    if k == "note-changed":
        now = notes.get(b.get("id"))
        if now is None:
            return (), "that note is no longer on the canvas"
        if now.text == b["text"]:
            return (), ""
        return (_canvas_op("note_change", {"note_id": now.id, "text": b["text"]}, [("note:" + now.id, now.text)]),), ""
    # description-changed
    if current.description == b.get("text"):
        return (), ""
    return (_canvas_op("description_set", {"text": b["text"]}, [("description", current.description)]),), ""
