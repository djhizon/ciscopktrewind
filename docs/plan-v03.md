# Plan: 0.3, the complete build

**Status: APPROVED 2026-12-01.** Owner: "0.3 should be the last big build; later versions only minor fixes.
Everything in 0.3. Make it stupid-proof." Design by the Fable architecture reviewer (2026-12-01), from the
S8/S9/S13 measurements, a full defect audit of 0.2, and a user-mistakes audit. Owner decisions:
- moves are undoable, but a plain `undo` skips them;
- the MCP server is standard library only;
- a **built-in connector** replaces the `[pt]` extra, so `pipx install ciscopktrewind` is the whole install;
- `start --background` and `stop` are added.

Read with: HANDOFF.md (all measurements), docs/plan-all-in-one.md (catalogue), docs/adr/, docs/upstream-bugs.md.

## What 0.3 delivers

- **Precise undo of one change for everything PT lets us read and write**, proven on real PT: S9, 34 of 34
  settings round-trip exactly.
  - PC, laptop and server settings: IP, mask, gateway, DHCP, DNS, IPv6, firewall on/off, MTU, duplex, MAC,
    port power, power.
  - Server services: DHCP pools, DNS A and CNAME records, HTTP/HTTPS on/off and pages, FTP on/off and users,
    SMTP/POP3, email domain, re-adding a removed email account, NTP, Syslog, TFTP, RADIUS port.
  - The canvas: cables plugged, unplugged or re-cabled; device added (removed again after asking), renamed,
    moved, powered off.
- **Rewind-only, said up front:**
  - a deleted device;
  - an email account added (PT has no remove);
  - AAA client lists, desktop firewall rules, IoT, wireless security (not readable).
- `redo`; named save points (`save --name X`, `rewind X`); `start --background`, `stop`; `selftest`.
- `--json` on every command, stable exit codes (`codes.py`), and `ciscopktrewind mcp` (stdio MCP server).
- The stall is fixed at its cause: concurrent requests swapped replies. Every request is sealed and every
  reply is checked; guards stay as defence in depth.
- Every 0.2 defect below is fixed, and the user mistakes below get a plain message, an automatic recovery,
  or a refusal.
- Multilayer switches; Windows tested in CI; a 30-device soak.

## Invariants (every package)

1. **Zero runtime dependencies.** Standard library only. (`packet-tracer-mcp` is no longer needed at
   runtime; tests may use dev deps.)
2. **JS values go through `_js()` (json.dumps)**, never f-strings. Every request is sealed (`pt_bridge.seal`)
   and wrapped in try/catch: an uncaught JS error opens a modal in PT and freezes the bridge.
3. **Never type `end` or `write memory`, and never touch the CLI tab's line** (ADR 10).
4. **No success without a read-back.**
5. **A failed or partial read is never a change**: `LabState.complete` / `DeviceState.unread`.
6. **A mutation is one guarded call that is never re-sent** (`ops.py`). An unknown outcome is resolved by
   re-reading.
7. **0.1 and 0.2 stores and timelines load and behave the same.** Snapshots without facts keep format 1 and
   the same ids.
8. **Existing text output stays unchanged** unless this plan changes it.
9. **Secrets** (IOS secrets, FTP and email passwords, NTP md5, HTTP credentials) are raw only inside snapshot
   files. Never in labels, timeline, logs, JSON, MCP, exceptions or reprs.
10. **Keyed by device key** (`store.device_key`: model + serial), never by display name. A device with an
    empty serial is weak-keyed: rewind only.
11. **One watcher per lab and one mutating operation at a time** (store locks). Background watching uses the
    same lock.
12. **Windows:** no POSIX-only calls without a Windows path; files are always opened with explicit encoding;
    paths may contain spaces and non-ASCII.

## Frozen interfaces (P0, written by the lead; change only through the lead)

- `model.py`: `Facts`, `FactValue`, `Snapshot.facts`.
- `transports/__init__.py`:
  - `DeviceState.facts` / `.unread`;
  - `TopoDevice`, `TopoLink`, `Topology`;
  - `LabState.hosts` / `.topology` / `.complete` / `.errors` / `.pt_time_ms`;
  - the `LabTransport` protocol.
- `ops.py`: `Op`, `Guard`, `OpResult`, outcomes. `codes.py`: exit codes.
- `facts.py`: `SCHEMA` and key grammar (the data is frozen; the functions are package C).
- `topology.py`, `timeline.py`, `transports/guard.py`, `api.py`: signatures frozen, bodies by their package.
- **Store API additions (package B implements, others call):**
  - `save(snapshot)`: format 2 when `facts`; a format-2 id never equals a format-1 id; rewrite only on a
    checksum failure of a known format.
  - `save_topology(lab_id, topo) -> topo_id` and `load_topology(lab_id, topo_id) -> Topology`:
    content-addressed.
  - `set_current_lab(lab_id, active_file, watcher_pid)`, `heartbeat(lab_id)`, `current_lab() -> dict | None`
    (keys: `lab_id`, `active_file`, `pid`, `heartbeat_at`, `watching`). Commands use it before
    device-overlap matching.
  - `lock(lab_id, kind)`, kind `"watch"` or `"op"`: a context manager. Raises `BusyError(holder)`. Stale after
    15 s without a heartbeat (`"op"`) or a dead pid (`"watch"`).
  - `timeline(lab_id)` never raises on a damaged line: it keeps a `{"kind": "damaged"}` placeholder in its
    place (so later entry numbers stay stable), and `timeline_damaged(lab_id) -> int` reports the count.
  - `save_checkpoint(..., label=None, keep=20)`: names are created atomically (no overwrite); labelled and
    "saved by you" points are never pruned, and the newest 10 "at start" points per lab are kept (lead
    decision 2026-12-01, so they can't grow without bound over a semester); the manifest adds `label`, `active_file`,
    `device_keys`, `facts_ids`, `topo_id`.
  - `forget(lab_id)`; `has_space(min_bytes) -> bool`.
- **Timeline entry kinds:** see `timeline.py`'s docstring.

## Defects in 0.2 (audit 2026-12-01, all confirmed against the code) → owner

| # | Defect | Owner |
|---|---|---|
| 1 | Batched requests reported under the wrong rid. **Fixed by the lead (`seal`)**; reply ids must still be checked | A |
| 2 | One failed save point, an `UnsafePlanError` in `describe_change`, or a `StoreError` kills `start` | F (watcher), I (CLI loop) |
| 3 | `rewind 18:14` picks the newest match (possibly "before undo"); no date; number vs hour ambiguity | I |
| 4 | Lab identity by device overlap: mass delete gives a new lab; template labs merge | B (pointer), F, I |
| 5 | The watcher logs our own undo/rewind as a student change (race) → intents | F, G, I |
| 6 | A failed undo is marked undone forever | F (`live`), I |
| 7 | Undo doesn't check the device is still at the change's state; unwatched work is reverted silently → "unwatched" entries; undo lists what else goes | F, G |
| 8 | Restores are chunked mid-block; the watcher's read resets the mode between chunks | E |
| 9 | One bad timeline line bricks everything | B |
| 10 | Save points: shared `__crwSave`, "at start" pruned, same-second name collision | E (per-call var), B |
| 11 | The watcher goes blind when the bridge host exits: reconnect and re-host | A |
| 12 | `rewound()` wrong after rewinding a rewind: replay | F |
| 13 | What was confirmed isn't what's applied (re-plan after "yes"); stale manifests → plan hash bound to confirmation | G, I |
| 14 | A rewind that succeeded can go unrecorded → intent before open, reconcile after | I, F |
| 15 | Redaction fails open (`key` with no indent; `ip ftp password`; `enable algorithm-type`): fail-closed fallback on sensitive keywords | B |
| 16 | Console output blocks leak secrets when a prompt isn't recognised: scan every output line | C |
| 17 | `DeviceState` repr shows config: done in P0 | (lead) |
| 18 | Windows: readers take no lock (`PermissionError`); privacy result not persisted | B |
| 19 | Duplicate display names flood the timeline → key-based watcher | F |
| 20 | Attribution looks at one poll only; rejected typos listed as the cause | F |
| 21 | A pure line reorder is reported as "VLAN table changed" | F |
| 22 | `history`/`log` need a live PT → use the lab pointer | I |
| 23 | One device that throws blinds the whole read → per-device try/catch, `complete=False` | E |
| 24 | Rewind "checked" can be vacuous (no IOS devices; removed devices unchecked) → check facts and topology | I |
| 25 | 0.2 overwrites a format-2 file it can't read → new id domain, rewrite only on checksum failure | B |
| m | `status` crashes on a `PT_ERROR` reply; >64-char name raises `ValueError`; version in two places; setuptools ≥77 for the `license =` string | I, E, K, K |

## User mistakes → behaviour → owner

Every message is plain words plus the exact command that fixes it.

**Installation**
- No Python, or Python under 3.11: README one line per OS; `status` shows the interpreter path and version. (K)
- Several Pythons: `status` shows the interpreter path. (K)
- Microsoft Store Python on Windows (`WindowsApps` in `sys.executable`): refuse with "install Python from
  python.org, then reinstall". (K)
- pip instead of pipx, or running from the repo: `python -m ciscopktrewind` works (`__main__.py`). (I)
- PATH not refreshed: README says reopen the terminal; `python -m` fallback. (K)
- `[pt]` and zsh bracket quoting: gone with the built-in connector. Old installs with `[pt]` still work. (A, K)
- Proxy env vars: loopback calls bypass proxies. (A)
- Proxy blocks the download: `setup --file <downloaded.pts>`, hash-checked; print the URL. (K)
- Controlled Folder Access, OneDrive, long paths: the rewind copy falls back to a private folder and says
  where. (I)
- Non-ASCII output: stdout reconfigured with `errors="replace"`. (I)
- UTF-16 paste files: BOM detection. (I)

**Packet Tracer**
- PT in `~/Applications`, `Program Files (x86)`, or translocated: search all usual roots. (K)
- Several versions: `status` shows which has the extension. (K)
- Not running, panel closed, extension not enabled: staged diagnosis that names the one missing step. (A, K)
- After installing the extension: numbered steps and "run setup again", not a failed connect. (K)
- Panel closed while watching: a specific message, and a gap entry. (A, F)
- No lab open: "No devices yet; watching starts when you add one". (F)
- `.pka` activity open: undo allowed; rewind refused with the reason (probe first). (I)
- Simulation mode: say link and DHCP checks wait for Realtime (probe). (E)
- PT updated: `status` says to run setup again. (K)
- PT crashes mid-undo: the open intent is reported on the next command. (F, I)
- PT closed with unsaved work: the lab pointer offers the last save point. (B, I)

**Usage**
- `start` twice: "Already watching this lab (since 18:02)"; exit 0. (B lock, I)
- Terminal closed: `start --background`; commands warn "not watching since 18:40". (I, F)
- Laptop sleep: gap entry "computer was asleep". (F)
- Another lab opened while watching: detect, switch sessions, say so. (F, I)
- `undo` with nothing recorded: "Nothing recorded for this lab. Run start first…"; exit 3. (I)
- Save point from another lab: refused (manifest device keys and file). (I)
- Ctrl+C mid-undo or mid-rewind: the interrupt is held until the step returns, then reconciled. (I)
- Disk full: checked before save points; plain message; keep watching. (B, F)
- Store folder deleted: recreated, with a message; `forget` command. (B, I)
- Typos like `undo R11` or `undo r1`: "No device named R11. Did you mean R1?", case-insensitive. (F, I)
- Latest change is old: "from two days ago. Undo it anyway?" (I)
- Agent and student at once: lab lock; an agent's bare undo never reverts a typed-CLI change without its
  number. (I, J)

**macOS / Windows**
- App Management blocking writes into the app bundle: name the real cause and the setting. (K)
- `status` prints the CPU architecture. (K)
- Examples use double quotes. (K)

## Packages

Wave 1 runs in parallel. Each package owns only its files, adds its own test files
(`tests/unit/test_<pkg>_*.py`), and runs its own tests plus a full run at the end. Packages code against the
frozen interfaces with fakes. **One Packet Tracer exists: workers run offline tests only, and the lead runs
every PT proof.**

| Pkg | Goal | Owns |
|---|---|---|
| A | Built-in connector (stdlib bridge host + client, compatible with the pinned extension), seal and reply envelopes, reply-id check, proxy bypass, reconnect/re-host, staged connection diagnosis, `guard.py` (expiry, ledger) | `transports/pt_bridge.py`, `transports/guard.py`, new `transports/bridge_host.py` |
| B | Store v2: format 2, topology docs, lab pointer and heartbeat, locks, tolerant timeline, save-point naming/retention/manifest, Windows read retry, privacy persisted, fail-closed redaction, `forget`, `has_space` | `store.py`, `normalize.py`, `redact.py` |
| C | Facts engine (`facts.py` functions); console output scan (16) | `facts.py`, `console.py` |
| D | Topology engine | `topology.py` |
| E | PT reads and writes: `read_lab` v2 (hosts with facts, topology, services in the full tier, per-device guard, `pt_time_ms`), `run(op)` for every `OpKind`, step-boundary chunking, per-call save variable | `transports/pt.py`, new `transports/pt_js.py` |
| F | Watcher and timeline: key-based; facts and topology changes; gaps, intents, unwatched; attribution across polls; reload/startup kept; `live`/`undoable`/`choose_undo`/`choose_redo` | `lab.py`, `timeline.py` |
| G | Apply: IOS restore through Ops (guarded, one call per chunk), `restore_facts`, `apply_topology`, `redo`; plan hash; reconcile unknown outcomes | `apply.py`, `verify.py` |
| H | Multilayer switches (SVIs, `no switchport`, `ip routing`, routed ports): planner rules, corpus goldens | `rules/ios.py`, `plan.py`, `parse.py`, `corpus/` |

Wave 2 starts after wave 1 is merged.

| Pkg | Goal | Owns |
|---|---|---|
| I | `api.py` and `cli.py`: every command via `api`; `--json`; exit codes; `redo`, `save --name`, `start --background`/`stop`, `forget`, `mcp` entry; every I-owned defect and mistake above | `api.py`, `cli.py`, new `__main__.py` |
| J | MCP server (stdio, stdlib): tools `status`, `history`, `undo`, `redo`, `rewind`, `save`, `log`; `undo {}` reply ≤ about 200 bytes; no secrets | new `mcp_server.py` |
| K | `setup`/`status`/compat (OS dimension, interpreter, architecture), `selftest`, `pyproject.toml` (drop the `[pt]` runtime dep; keep `[pt]` as an empty alias), CI | `compat.py`, `pt_setup.py`, new `selftest.py`, `pyproject.toml`, `.github/` |
| L | Proof runs, README, demo, docs, ADRs (lead) | `proof/`, `docs/`, `README.md` |

## Proof (lead, on real PT), required before release

- S9 settings through real `undo`.
- Every cable type.
- Add, rename, move, power.
- Services.
- `run_pt.py` 82/82 and `run_v02.py` 11/11 unchanged.
- The two-client sealed test: 1,000 requests, 0 lost, 0 crossed.
- Multilayer.
- A 60-minute, 30-device soak with a second client: 0 duplicate executions, 0 mislabelled changes, p99 under
  1 s.
- `selftest` on macOS.
- README and demo re-recorded (docs/RELEASING.md).

## Accepted limitations (lead decisions, 2026-12-01, after the 0.3 audit)

- **Canvas undo doesn't re-check the whole device's state.** It touches only its own cable, note, device or
  description, and every Op is guarded inside Packet Tracer (serial, port free / linked to exactly X, name free,
  note text, description). IOS and settings undo do re-check (restore_ios, restore_facts).
- **Two copies of one template lab share a history** (same device serials). Treating "Save As" as the same lab is
  what students expect; rewind refuses a save point taken from the other file (manifest active_file/device_keys).
- **Redaction may hide harmless numbers** (`tunnel key 5`, `key 1` under a key chain). It fails closed: nothing
  secret leaks; the cost is a hidden number in history/log text.
- **Leaving VTP transparent mode can't be undone precisely** (a config without vtp lines doesn't say server or
  client): undo can't put it back exactly; use rewind.
- **Creating or deleting a web page, removing an added email account, AAA clients, desktop firewall rules, IoT,
  wireless security**: Packet Tracer has no API for them; rewind only, said up front.
