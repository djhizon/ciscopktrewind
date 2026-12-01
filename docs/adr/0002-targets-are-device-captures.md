# 0002. Restore targets are device captures, never hand-written text

Status: accepted (2026-12-01)

## Context

PT rewrites what you type (`eq 23` → `eq telnet`, `password cisco` → `password 7 …`) and always prints default lines (`duplex auto`, `interface Vlan1`, `license udi …`). Diffing hand-written text against device output produced `no` lines PT rejects.

## Decision

A snapshot is only ever what the device itself printed. Pasted configs are allowed but marked `imported` and need confirmation to restore.

## Consequences

No phantom differences from formatting. A pasted config can't silently pass for a real one.
