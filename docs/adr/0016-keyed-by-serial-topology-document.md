# 0016. Devices are keyed by serial; the canvas is one lab document

Status: accepted (2026-12-01)

## Context

0.2 found devices and labs by name and by overlap. That broke in real use:

- Two devices with the same display name flooded the timeline with changes (0.2 audit, defect 19).
- A lab was recognised by which devices it shared with a known lab. Deleting many devices looked like a new lab, and two labs made from one template merged (defect 4).
- A renamed device would look like one device removed and another added, with its cables re-made.

Packet Tracer gives most devices a serial number. PCs have one too (for example PC1 `PTT0810XQ31`). Serials survive closing and reopening the lab (spike S12), and a copy-pasted device gets a new, unique serial (spike S14).

## Decision

- **Device key = model + serial** (`store.device_key`), never the display name. A device with an empty serial gets a weak key from model and name and is rewind only.
- **The canvas is one document per lab.** Devices, cables, notes and the lab description are read as one `Topology` and saved content-addressed (`save_topology`). Changes are found by comparing two documents by device key, so a rename is one "renamed" change.
- **The lab is found through a pointer**, not by guessing from device overlap. The store remembers the current lab, its open file and the watcher (`current_lab()`).

## Consequences

Renames, moves, power changes, cables, notes and the description can all be undone. The engine proof undid 11 of 11 canvas changes on real PT, each read back exactly as before.

Two copies of one template lab share a history, because their devices have the same serials. This is accepted: students expect "Save As" to be the same lab. Rewind still refuses a save point taken from the other file (the manifest stores the file and the device keys).
