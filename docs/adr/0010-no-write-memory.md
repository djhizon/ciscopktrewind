# 0010. No `write memory` by default

Status: accepted (2026-12-01)

## Context

The startup-config is often the student's last known-good state. Mats2208's apply path always writes memory (recorded in `docs/upstream-bugs.md`).

## Decision

Restores change the running-config only.

## Consequences

A reload brings back the saved config, which is the conservative choice. Saving stays the student's decision.
