# 0007. PT access is injected; packet-tracer-mcp is an optional extra

Status: superseded (2026-12-01)

Superseded by [0015](0015-sealed-requests-built-in-connector.md): 0.3 has a built-in connector; `[pt]` is an empty alias.

## Context

Mats2208's MCP owns the PT bridge and its token. Reimplementing his protocol would mean reading his token ourselves.

## Decision

`PTTransport` takes a `send_and_wait(js, timeout)` callable. The CLI's `pt` commands get one from `ciscopktrewind[pt]`, which imports his bridge lazily: it uses his running bridge or hosts one. The core imports nothing of his.

## Consequences

Zero-dependency core; his MCP can call us with its own sender. Pinned to `packet-tracer-mcp>=0.12,<0.13` because we use non-public modules.
