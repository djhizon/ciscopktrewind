# 0004. Apply by structure on PT, never send `end`

Status: accepted (2026-12-01)

## Context

PT's `device.enterCommand(cmd, mode)`: mode `global` resets to global config, `''` keeps the sub-mode. Unlike real IOS, PT doesn't fall back to global for a top-level command typed in a sub-mode: it rejects it and everything after (spike 1). Sending `end` makes IOS print `%SYS-5-CONFIG_I` into the console of a student who may be typing (spike 2).

## Decision

Each step re-enters its parents from global (`to_commands`). Plans never contain `end`. The PT transport stops at the first rejected command so children never land in the wrong mode.

## Consequences

A few extra commands per plan; restores are invisible in the student's CLI, so the tool must show what it did.
