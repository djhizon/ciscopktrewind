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
