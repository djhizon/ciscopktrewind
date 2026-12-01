"""Canonical form and digests.

Two reads of an unchanged device must compare equal, and any real change must
not. The canonical form is `render(parse(text))`: headers, comments, blank lines,
trailing spaces and the final `end` are gone; order, duplicates and banners are
kept exactly.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable

from .model import VlanEntry
from .parse import parse, render


def canonical(text: str) -> str:
    return render(parse(text))


def config_digest(text: str) -> str:
    """sha256 of the canonical config text."""
    return hashlib.sha256(canonical(text).encode("utf-8")).hexdigest()


def state_digest(text: str, vlans: Iterable[VlanEntry] = ()) -> str:
    """sha256 of canonical config plus the VLAN table: a snapshot's id.

    VLANs are sorted by number first, so the order the device lists them in
    doesn't change the id.
    """
    payload = {
        "config": canonical(text),
        "vlans": [[v.number, v.name] for v in sorted(vlans, key=lambda v: (v.number, v.name))],
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# --- 0.3: snapshots with facts (format 2) ------------------------------------------
#
# A snapshot with facts gets an id from a different domain, so it can never collide
# with a format-1 id: format-1 ids hash a JSON object that starts with '{', format-2
# ids hash a text that starts with the tag below. Snapshots without facts keep
# `state_digest` exactly (0.1/0.2 ids stay byte-identical).

_FACTS_DOMAIN = "ciscopktrewind snapshot format 2\n"


def facts_json(facts) -> str:
    """Canonical JSON of facts: [[key, value], ...] sorted by key, ASCII, no spaces.
    Values are JSON scalars (str, int, bool); JSON keeps `true` and `1` apart."""
    items = sorted(((k, v) for k, v in facts), key=lambda kv: kv[0])
    return json.dumps([[k, v] for k, v in items], ensure_ascii=True, separators=(",", ":"))


def snapshot_digest(text: str, vlans: Iterable[VlanEntry] = (), facts=()) -> str:
    """A snapshot's id: `state_digest` when there are no facts (format 1), else a
    domain-tagged sha256 over the state digest and the canonical facts (format 2)."""
    base = state_digest(text, vlans)
    facts = tuple(facts)
    if not facts:
        return base
    blob = _FACTS_DOMAIN + base + "\n" + facts_json(facts)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
