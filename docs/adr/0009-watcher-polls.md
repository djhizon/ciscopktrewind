# 0009. The watcher polls; it doesn't hook

Status: accepted (2026-12-01)

## Context

Students type in PT's CLI tab, which no tool call sees, so hooking into tool calls (e.g. Mats2208's apply path) can't catch their mistakes. Spike 2: reading running-config through the device API every second doesn't disturb a student's prompt, half-typed line or mode.

## Decision

`ciscopktrewind pt watch` reads each device about once a second and saves a snapshot whenever the state hash changes.

## Consequences

Cheap reads (7–18 ms measured); a bridge blip is reported once and retried.
