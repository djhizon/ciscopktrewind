# 0009. The watcher polls; it doesn't hook

Status: accepted (2026-12-01)

## Context

Students type in PT's CLI tab, which no tool call sees, so hooking into tool calls (e.g. Mats2208's apply path) can't catch their mistakes. Spike 2: reading running-config through the device API every second doesn't disturb a student's prompt, half-typed line or mode.

## Decision

`ciscopktrewind start` reads the whole lab about once a second and records a change whenever a device's state or the canvas changes. (The older per-device `ciscopktrewind pt watch` still works the same way.)

## Consequences

Cheap reads (7–18 ms measured); a bridge blip is reported once and retried.
