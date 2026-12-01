# ciscopktrewind: architecture plan (draft 1, 2026-12-01)

Produced by a Fable architecture review of the spikes and of Mats2208/MCP-Packet-Tracer (ref clone: `~/Projects/MCP-Packet-Tracer-ref`, commit bd3bc03). The lead checked the key claims against the code (write memory, comma split, request-ID bug). Three decisions are still open; see the end.

## Findings that changed the plan

- The spike harness reused one request ID per process, so a late reply could be read as the next call's answer. Fixed in `spikes/pt_send.py`.
- Results must be reported with `JSON.stringify`. The bridge escapes only `\`, `'` and `\n`.
- His apply path (`ios_verify_js.py`) enters `global` once, sends every line with mode `''`, and always runs `write memory`. That overwrites startup-config on every apply.
- `pt_backup_config` reads startup-config, not running-config, and splits on commas (`project.py:125`). It is not a usable snapshot source.
- `IosApplyCheck.send` (`ios_verify.py:101`) is the choke point for his acl/nat/routing/switching tools. `pt_cli` and deploy go elsewhere.
- **Hooks in his tools don't catch student mistakes.** Students type in the CLI tab, which no tool call sees. The product needs a watcher that polls running-config and snapshots on change.
- VLANs may live in `vlan.dat`, outside running-config. His docs list a `VlanManager` read API (`skill/reference/script-engine-api.md:114`).

## 1. Architecture

**Diff engine:** our own (recommended), with hier_config kept as a dev-only test oracle. Zero runtime dependencies.

Modules under `src/ciscopktrewind/`:

| Module | Responsibility |
|---|---|
| `model.py` | Frozen dataclasses, no logic |
| `parse.py` | Text to `ConfigTree` and back; banner-aware |
| `normalize.py` | Canonical form: drop volatile lines (`Building configuration`, byte count, `!`), whitespace |
| `rules/ios.py` | All IOS semantics as data tables |
| `rules/pt.py` | PT quirks: status codes, per-model non-negatable lines |
| `plan.py` | `diff()` and `plan()`; pure functions |
| `apply.py` | Executor over a `Transport`; refuses a stale plan |
| `verify.py` | Re-read and compare |
| `store.py`, `redact.py` | Snapshot store; display and export redaction |
| `transports/` | `paste.py`, `pt.py` (v1), `ssh.py` (v2) |
| `cli.py` | `snapshot`, `history`, `diff`, `plan`, `restore`, `watch` |

Types:
- `Snapshot`: sha256 id of canonical text, raw text, device identity (serial, model, hostname), source, origin (`captured` or `imported`), timestamp, optional VLAN table.
- `ChangeSet`: added, removed and reordered `(path, line)` entries.
- `RestorePlan`: ordered `Step(parent_path, line, kind)`, plus `base_hash`, `target_id` and unrestorable lines with reasons.
- `ApplyResult`: per-step status and output.
- `VerificationResult`: `verified`, `mismatch`, `unverified` or `error`, plus residual diff. Mirrors his vocabulary.

Transport protocol: `read_config()`, `apply(steps)`, `identity()`.
- **PT:** takes an injected `send_and_wait(js, timeout)` and never imports his package. Top-level lines go in `global`, children in `''`.
- **Paste:** renders steps with explicit `exit` lines.
- **SSH (v2):** prefer native `configure replace`, and keep our verify.

Rules in `rules/ios.py`:
- **Single-valued keys** (`ip address`, `description`, `router-id`, `switchport mode`): overwrite, never negate first.
- **Order-sensitive sections** (numbered ACLs): delete the whole section and re-create it.
- **Default markers:** a current `no …` line is never negated.
- **Non-negatable lines:** excluded from the plan but still compared.
- **Ordering:** definitions before references on add, the reverse on remove.

## 2. Security model

| Threat | Control |
|---|---|
| Secrets on disk | User state dir, never the cwd; dirs 0700, files 0600. Stored raw because restore needs fidelity. `export --redact` for sharing. |
| Secrets sent to an LLM through MCP | History and diff replies are redacted by default. |
| Prompt injection via config text | Restore accepts a snapshot id only, never free-form commands. Replies label config as data. |
| JS injection | One template; every value through `json.dumps(ensure_ascii=True)`; commands as a JSON array. Reject newlines and control characters. Tests use hostile names. |
| Bridge token | Never read, logged or stored by us. Unique rid per call. No new endpoints. |
| Tampered or shared snapshot | Plans contain only target lines or negations of current lines, in config mode. Denylist `do`, `reload`, `erase`, `copy`, `delete`. Imported snapshots need confirmation with the plan shown. Refuse on serial or model mismatch. |
| Stale plan | `base_hash`; re-read and refuse on mismatch. |
| Restore makes things worse | Snapshot before every restore. Never claim success without `verified`. |
| Path traversal | Filenames are hashes. |
| Fixtures leaking secrets | CI check on unredacted secret lines. |

The sha256 detects corruption, not a local attacker with write access; the docs should say so.

## 3. Scope

**v1:** core library, paste CLI, and PT transport (on-demand snapshot, watcher, restore, verify). Devices: 2911 router and 2960 switch. Features: interfaces, IPs, static routes, OSPF, ACLs, DHCP pools, and VLANs only if spike 3 passes. Ship paste first, as the CI harness; PT second, as the product.

**Not in v1:** SSH, `.pkt` checkpoints in our core (they belong in his PR, phase 2), the Claude skill, a web UI, multi-device atomic restore, non-IOS devices, and `write memory` by default.

**v2 candidates:** SSH, a browser paste page with a strict CSP, lab checkpoints, more models.

## 4. Engineering method

**Layout:** `src/ciscopktrewind/`, `tests/{unit,golden,property}/`, `corpus/`, `proof/`, `docs/adr/`, `spikes/`.

**Testing:**
- **Unit:** rule tables and the parser.
- **Golden:** PT captures of (good, broken, plan, after) committed as cassettes. CI checks the planner reproduces the PT-verified plan.
- **Hypothesis properties:** `diff(a,a)` is empty; parse and render round-trip; normalisation is idempotent; plan lines are a subset of target lines and negations.
- **Oracle:** hier_config comparison where no rule fires.
- **No IOS simulator in CI.**
- **Published pass rate:** comes only from `proof/run_pt.py` run on real PT, recording PT version, models, seed and date, and every failure.

**Definition of done:** tests pass; any PT-facing change has a new cassette; no success without verification; Limitations updated; an ADR for any rule decision.

**ADRs:**
1. Own diff engine, hier_config as oracle
2. Targets are device captures only
3. Section replacement for order-sensitive lists
4. Structured apply on PT
5. Verification by canonical equality
6. Secrets stored raw, redacted on display
7. Transport injection, no import of packet-tracer-mcp
8. No simulator in CI
9. Watcher polling versus hooks
10. No `write memory` by default

**Credibility:** keep the spikes and their failures, including the false "9/9". Every rule cites its capture. AI_USAGE.md says what was generated and what was measured.

## 5. Integration contract with Mats2208's MCP

**We expose:**
- `capture(transport)`, `plan(current, target)`, `restore(transport, target)`, `SnapshotStore`, `PTTransport(send_and_wait)`.
- Results with `to_dict()` using his field names: `verified`, `verification`, `rejected_lines`.

**His PR adds:**
- An optional extra `rewind`.
- `tools/rewind.py` with `pt_config_history`, `pt_config_diff`, `pt_config_restore`.
- A best-effort pre-apply capture in `IosApplyCheck.send`.
- Regenerated `CODEMAP.md` and `tests/fixtures/tool_api.json`, and tests with a fake `send_and_wait`.

**Without our package:** the hook is a no-op and the tools return an install hint. Existing replies don't change. Open an issue with him before writing the PR.

## 6. Risks and next spikes

**Risks:**
- The watcher disturbs a typing student.
- VLAN state sits outside running-config.
- PT rejects re-entry of hashed secrets.
- His tools' `write memory` erases the last good startup-config.
- The standalone path still needs his extension installed in PT.

**Spikes:**
1. **Honest round trip.** Fixed harness; target is a device capture; 10+ mistakes including `password 7` re-entry and numbered ACLs. Pass: each mistake applies with status 0 and changes the config; each restore has zero rejected lines and canonical equality.
2. **Concurrent human.** A real person in `config-if` during 50 polls and one restore. Pass: prompt and mode unchanged, no lost keystrokes. Fail: drop the watcher for on-demand snapshots plus hooks.
3. **2960 VLANs.** Delete a VLAN, then restore. Pass: snapshot (running-config plus `VlanManager`) captures it, restore recreates id and name, read-back matches.

## 7. Decisions (user, 2026-12-01)

1. Own diff engine; hier_config is a dev-only test oracle.
2. Watcher in v1 (spike 2 passed: restores that never send `end` leave a typing student undisturbed).
3. Contact Mats2208 now, with spike 1 and 2 evidence.
