# 0008. No IOS simulator in CI

Status: accepted (2026-12-01)

## Context

A simulator would test our model of IOS against our model of IOS.

## Decision

CI runs the offline suite (unit, golden captures from real PT, Hypothesis properties, scripted-device flow tests). Correctness against IOS comes only from `proof/run_pt.py` on real PT, published with version, seed and every failure.

## Consequences

The pass rate is real but needs a person with PT to rerun it.
