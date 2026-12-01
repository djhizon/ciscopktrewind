# 0006. Secrets stored raw, redacted everywhere else

Status: accepted (2026-12-01)

## Context

A restore must type the real `password 7 …` / `enable secret 5 …` back. Type 7 is reversible and 5/8/9 hashes crack offline, so all of them are secrets.

## Decision

Snapshots are stored raw in a private store (0700/0600, symlinks refused, checksummed). Everything shown, exported, diffed or pasted is redacted unless the user asks (`--show-secrets`). A CI test fails if the test corpus holds an unlisted secret, and never prints it.

## Consequences

An independent security review found 11 issues in the first version; all reproduced and fixed test-first. Windows file modes aren't enforced (documented).
