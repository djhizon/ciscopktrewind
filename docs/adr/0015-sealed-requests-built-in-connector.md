# 0015. Sealed requests and a built-in connector replace the `[pt]` extra

Status: accepted (2026-12-01)

## Context

Up to 0.2, talking to Packet Tracer needed the `ciscopktrewind[pt]` extra, which pulled in Mats2208's `packet-tracer-mcp`, pinned to `>=0.12,<0.13` because we used its non-public modules (ADR 0007). That meant a second package to install, a version pin to keep up with, and brackets that zsh users must quote.

Spike S13b found the cause of the 0.2 "stall". The bridge runs every queued request as one script, and each request declares a `function reportResult`. Declarations are hoisted, so the last one wins and every request in the batch reports under the last request's id. With two clients sending 80 requests at the same moment, 10 never got an answer and 6 got the other client's reply.

## Decision

- **Seal every request.** `pt_bridge.seal()` wraps each request in its own function scope with a local `reportResult`, so batched requests can't see each other. Every reply also carries the request id inside it (`guard.envelope`), and a reply for another id is dropped, never used.
- **Built-in connector.** `transports/bridge_host.py` hosts the connection to Packet Tracer using only the Python standard library. It works with the same pinned v0.12.0 extension. If another bridge is already running, we use it.
- **Install is one line.** `pipx install ciscopktrewind` is the whole install. The `[pt]` extra stays as an empty alias, so old instructions still work.

## Consequences

Measured with the sealed requests: 1,000 requests from two clients at the same moment, 0 never answered, 0 misdelivered, 0 wrong reply parsed, in 84 seconds.

ciscopktrewind still has zero runtime dependencies. `packet-tracer-mcp` is used only in the dev tests that check our bridge and his can share the port and token. The Packet Tracer extension itself is still Mats2208's v0.12.0 build, installed by `setup`.

The batching bug is in his bridge too. It is recorded in `docs/upstream-bugs.md` with the suggested fix and has not been posted yet.
