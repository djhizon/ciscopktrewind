# 0018. What is rewind-only, and the limitations we accept

Status: accepted (2026-12-01)

## Context

ADR 0012 split the work into two verbs: `undo` for one change, `rewind` for the whole lab. 0.3 makes `undo` cover everything Packet Tracer lets us read and write. The spikes showed where that stops:

- Email accounts can be added, but Packet Tracer has no call to remove one (spike S9).
- An existing web page can be edited, but creating or deleting a page fails with every call tried (spike S14).
- AAA client lists, desktop firewall rules (only on/off is readable), IoT and wireless security can't be read at all (spike S9).
- A deleted device can't be brought back exactly: its config, modules and settings are gone with it.

## Decision

These are **rewind only**, and `undo` says so up front instead of trying:

- a deleted device;
- an email account that was added;
- a web page that was created or deleted;
- AAA clients, desktop firewall rules, IoT and wireless security;
- devices with an empty serial (ADR 0016).

We also accept these limitations, decided after the 0.3 audit:

- **Canvas undo doesn't re-check the whole device.** It touches only its own cable, note, device or description, and each Op is guarded inside Packet Tracer (ADR 0014). IOS and settings undo do re-check the device.
- **Two copies of one template lab share a history** (ADR 0016).
- **Redaction may hide harmless numbers**, such as `tunnel key 5`. It fails closed: nothing secret leaks, but a number may be hidden in history or log text.
- **Leaving VTP transparent mode can't be undone precisely.** A config without `vtp` lines doesn't say whether the switch was server or client. Undo can't remove the vtp lines; it reports the device as only partly restored and points to rewind.
- **A plain `undo` skips moves.** Moving a device can be undone, but only by its number.

## Consequences

The student is never surprised. Every change has a way back, and the message says which one: an exact undo, or a rewind that takes the whole lab back. When Packet Tracer adds the missing calls, an item can move from this list to `undo` with a new schema row (ADR 0013).
