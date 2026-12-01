# 0003. Order-sensitive lists are rebuilt, not patched

Status: accepted (2026-12-01)

## Context

In IOS, `no access-list N <entry>` removes the whole numbered list, and new entries are appended (spike 1). Named ACLs are also first-match, top to bottom.

## Decision

Any change to a numbered or named ACL removes the list and re-adds it in order. OSPF/EIGRP `network` order is treated as meaningful only when ranges overlap (checked with `ipaddress`); otherwise it's cosmetic.

## Consequences

A restore briefly has no ACL (IOS then permits all) for the length of a few commands. Accepted and documented; the alternative is a wrong ACL that stays wrong.
