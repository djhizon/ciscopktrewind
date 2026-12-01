# Upstream issues found in Mats2208/MCP-Packet-Tracer

Our record of problems found in his repo while building ciscopktrewind. **Nothing here has been posted to GitHub** (user's decision, 2026-12-01). Local fixes live on branches in `~/Projects/MCP-Packet-Tracer-ref`. Ready-to-post drafts: `docs/outreach/mats2208-issue.md`.

| # | Status | Issue | Local fix |
|---|---|---|---|
| 1 | Bug, reproduced, **fixed locally** | `pt_backup_config` splits startup-config lines on commas | branch `local/fix-backup-comma-split` (uncommitted); patch `docs/upstream-patches/0001-backup-config-keep-comma-lines.patch` |
| 2 | Design question | His IOS apply path always runs `write memory` | none (not a bug; ask him) |

## 1. `pt_backup_config` splits lines that contain a comma

- **Where:** `src/packet_tracer_mcp/adapters/mcp/tools/project.py`. The tool reads `device.getStartupFile()`, which PT returns comma-separated, then rebuilds lines with `startup.split(",")`.
- **Repro** (PT 9.0.0, macOS, 2911 R1, v0.12.0 at bd3bc03, 2026-12-01): set `description uplink, to core` on Gi0/2, `write memory`, split `getStartupFile()` on `,`. Result: `" description uplink"` and a bogus `" to core"`. Pasting that backup into a device fails on the bogus line.
- **Fix used locally:** read `d.enterCommand('show startup-config','enable').second`. PT returns real newlines: header `Using N bytes`, config, `end`; or `startup-config is not present`. Comma lines stay intact (measured). Fall back to the old comma split only if the show command is unavailable.
- **Local fix (2026-12-01):** new pure helper `startup_config_lines(show_text, comma_text)` in `project.py`. The tool's JS also reads `show startup-config`; the comma split stays only as the fallback. Written test-first per his CONTRIBUTING: 4 tests in `tests/test_backup_metadata.py` (`TestStartupLinesKeepCommas`) failed before the fix and pass after. His full suite: 1,696 passed before, **1,700 passed / 1 skipped** after. Live check on R1: the fixed helper keeps `description uplink, to core`; the old code still produces the bogus ` to core`. The pyflakes warning `pathlib.Path imported but unused` in that test file predates the change.
- **Impact on ciscopktrewind:** none directly. We never use `pt_backup_config`; snapshots come from `show running-config` plus the VLAN table.

## 2. Unconditional `write memory` after applying IOS config

- **Where:** `src/packet_tracer_mcp/infrastructure/generator/ios_verify_js.py`, `configureIosDevice` runs `d.enterCommand('write memory','enable')` after every apply.
- **Why it matters for us:** it overwrites the last known-good startup-config every time one of his tools changes a device. ciscopktrewind won't write memory by default, and an integration would want this to be a flag.
- **Status:** a question for him, not a bug.

## Batched requests report under the wrong rid (found 2026-12-01, spike S13b)

**Where:** `live_bridge.py` `report_result_js()` (~line 107) emits a top-level `function reportResult(d){...rid...}`;
`/next` hands the extension every queued request joined by `\n`, which runs as ONE script.

**What happens:** function declarations are hoisted, so in a batch of two or more the last `reportResult`
wins and every request in the batch posts its result under the LAST request's rid. The other callers
never get an answer (they wait out their timeout, which looked like a 30-60 s "stall"), and the last
caller can receive another request's reply. Any two clients at once trigger it, e.g. the MCP server
plus ciscopktrewind, or two agent tool calls in flight.

**Measured:** two clients firing 40 pairs of echo requests at the same moment: 10 of 80 never answered,
6 of 80 got the other client's reply. With each request sealed in its own scope: 0 and 0.

**Fix (ours, shipped):** `pt_bridge.seal()` wraps each request in an IIFE with a local
`var reportResult = function ...`. **Upstream fix suggestion:** do the same in the bridge when it builds
a request (or when it joins a batch), so every client is safe. Not posted to GitHub yet (owner's rule).

## Packet Tracer crashes on HttpServer.getPage while HTTP is off (found 2026-12-01, 0.3 engine proof)

**Where:** Packet Tracer 9.0.0 itself (not Mats2208's code). `getProcess('HttpServer').getPage(name)` called on a
Server-PT whose HTTP service is disabled (`setEnable(false)`) crashes PT: SIGSEGV, `CIpAddress::CIpAddress(const&)`
called from `Http::CHttpServer::getPage` <- `getPageContents` <- `Ipc::_HttpServer_getPage`
(crash report PacketTracer-2026-12-01-221809.ips).

**Workaround (ours):** never call getPage/getPageContents unless HttpServer.isEnabled() is true in the same call.
Worth passing on to Mats2208: his `server_http_js` and `web_read_js` call `getPage`; a student or agent that turned
HTTP off first would crash PT. Not posted (owner's rule).
