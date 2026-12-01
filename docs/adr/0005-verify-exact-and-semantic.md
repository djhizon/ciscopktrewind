# 0005. Verification reports exact and semantic match separately

Status: accepted (2026-12-01)

## Context

PT reorders some interface lines after a restore. A pure text comparison would call correct restores failures; a pure planner check would let the planner grade itself.

## Decision

`verify()` reports `exact` (canonical text + VLAN hash equals the snapshot id) and `semantic` (the planner finds nothing left). Verified = semantic and no rejected command. The proof report shows how many passes were exact.

## Consequences

Honest numbers: 82/82 verified, 64/82 text-identical (`proof/results/2026-12-01-seed7-n60.md`).
