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

from dataclasses import dataclass
from typing import Literal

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
