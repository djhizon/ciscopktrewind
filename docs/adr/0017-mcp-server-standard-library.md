# 0017. The MCP server uses only the standard library

Status: accepted (2026-12-01)

## Context

0.3 lets AI assistants use ciscopktrewind through MCP. The usual way is an MCP SDK, which brings its own dependencies. ciscopktrewind has had zero runtime dependencies since ADR 0001, and 0.3 removed the last optional one (ADR 0015). A student should not need more than `pipx install ciscopktrewind`.

An assistant and a student can also act on the same lab at once. The soak test ran a second client reading the lab while the watcher ran: 301 reads, p99 229 ms, no lost or misdelivered replies.

## Decision

`ciscopktrewind mcp` runs a small MCP server written with the standard library: JSON-RPC 2.0 over stdin and stdout, one message per line. It has seven tools: `status`, `history`, `undo`, `redo`, `rewind`, `save` and `log`. Each tool calls one `api` function, the same one the command line uses.

- Without `confirm`, `undo`, `redo` and `rewind` return a plan and a `plan_id`. A second call with that `plan_id` applies exactly that plan. `confirm: true` applies at once, except for steps that need their own confirmation, such as removing a device.
- Replies are short: the text of `undo`, `redo` and `save` is capped at 200 bytes.
- Secrets never appear in replies. Text and data are redacted before they are sent.
- An agent's plain `undo` never reverts a change typed in a CLI tab unless it gives that change's number.

## Consequences

No new package to install or pin. We maintain the protocol code ourselves and list the protocol versions we support in `mcp_server.py`. Because both the MCP tools and the CLI go through `api.py`, they share the same checks, locks and exit codes.
