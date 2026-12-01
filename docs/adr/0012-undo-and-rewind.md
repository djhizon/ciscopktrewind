# 0012. Two verbs: undo one change, rewind the whole lab

Status: accepted (2026-12-01)

Partly superseded by [0018](0018-rewind-only-and-accepted-limitations.md): in 0.3, undo covers hosts, services and the canvas; 0018 lists what stays rewind only.

## Context

The user wants an undo for every interaction in Packet Tracer. Some state can be read and written precisely (IOS configs, VLANs; PC and server settings and cables were measured as restorable too); much cannot (deleted devices, modules, wireless settings, IoT programs).

## Decision

`undo` reverses exactly one change on one device and verifies it; `rewind` takes the whole lab back to a save point. Both are on one numbered timeline (`history`), and the output always says which kind is happening and what else goes with it. In 0.1, `undo` covers routers and switches; everything else is covered by `rewind` until precise undo lands for it (plan-all-in-one.md, 0.3). Our own undos and rewinds are recorded so repeated `undo` walks back instead of undoing itself, and changes taken back by a rewind are no longer offered for undo.

## Consequences

Nothing a student can do is without a way back, and the user is never surprised by what a command touches.
