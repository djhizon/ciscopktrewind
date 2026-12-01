# 0001. Own diff engine; hier_config only as a reference

Status: accepted (2026-12-01)

## Context

Spike 1 used hier_config 4.0 as the undo engine on a real PT 2911: 9 of 12 student mistakes restored. Two of the three failures were dangerous: undoing an added numbered-ACL line emitted `no access-list 101 <line>`, which deletes the whole ACL on IOS, leaving the interface unfiltered; a lost first ACL line was re-added at the end, so telnet stayed open.

## Decision

Write the planner ourselves (`plan.py`, `rules/ios.py`). Every IOS rule lives in one data table. hier_config is not a runtime dependency.

## Consequences

Zero runtime dependencies, which also matters for anything that adopts us (Mats2208's MCP). We own the parser, including banners. Proof: spike 1's 12 cases, then 82/82 on PT (`proof/results/`).
