# Handoff: ciscopktrewind (read this first in a new session)

Last updated 2026-12-01. **Renamed** ios-rewind → **ciscopktrewind** (package, command, store dir `~/.local/state/ciscopktrewind`, env `CISCOPKTREWIND_HOME`, folder `~/Projects/ciscopktrewind`); dated proof records keep the old name on purpose.
Full history of that session (decisions, reasoning, test output):
`~/.claude/projects/-Users-dj/69e28bd1-5c0c-4c46-8ed9-a15f353f99c8.jsonl`. It's long; search it rather than reading it all.

## What we're building

`ciscopktrewind` (working name, renamable): automatic config snapshots and **verified** rollback for Cisco IOS, for students who break their Packet Tracer labs and can't get back. IOS has no undo, and nobody saved the old config.

- A standalone repo owned by the user, meant as a pinned GitHub showcase of real problem-solving. Not AI slop. Niche is fine; usefulness and rigor matter.
- The core is deterministic and works with no AI.
- It plugs into **Mats2208/MCP-Packet-Tracer** (one maintainer, MIT, Python) as an optional dependency: a small PR in his repo, while staying our own repo.
- Plan and security model: **`docs/architecture-plan.md`**. Read it before designing anything.

## How the user wants us to work

- Use **Fable** (`model: "fable"`) for architecture, security, feature and method decisions. **One Fable agent at a time, don't spam agents.** Opus 5.5 for routine implementation.
- Ask before commits, pushes, creating the GitHub repo, or posting anything to Mats2208's repo. Nothing has been committed and there's no git repo yet.
- Don't enter the user's passwords (NetAcad sign-in is theirs). Don't approve permission prompts for them.
- **Don't use computer use** (user: too slow, not worth it). Exhaust APIs and scripts first; batch any unavoidable manual step into one ask.
- Short plain-English updates. Bring the user decisions, not surveys of options.

## Environment

- macOS 15.7, Intel i9. Packet Tracer **9.0.0** at `/Applications/Cisco Packet Tracer 9.0.0/`. Mats2208 verified on 9.0.1; updating is optional.
- Docker 29, Python 3.13, uv (Homebrew), `gh` signed in as djhizon.
- Project venv: `~/Projects/ciscopktrewind/.venv` (hier_config 4.0.0, pydantic 2.14).
- Reference clone of his repo: `~/Projects/MCP-Packet-Tracer-ref` at bd3bc03, with its own `.venv` (his test deps). Branch `local/fix-backup-comma-split` holds an uncommitted local fix; see `docs/upstream-bugs.md`. `uv` is NOT installed (the Homebrew install was cut off); use `python3 -m venv`.
- His extension v0.12.0 is installed in PT (we replaced the user's old v3, which predates the token). Window: Extensions → MCP BUILDER, showing Activity/Tools tabs.

## Talking to Packet Tracer without the MCP

We run his bridge standalone and send Script-Engine JS directly. No MCP registration needed.

```bash
cd ~/Projects/ciscopktrewind/spikes
export PT_MCP_SRC=~/Projects/MCP-Packet-Tracer-ref/src
../.venv/bin/python -u pt_bridge_server.py      # keep running (background); prints "PT connected"
../.venv/bin/python pt_send.py 'reportResult("devices="+ipc.network().getDeviceCount())'
```

If PT shows "Bridge: offline", open the MCP Control Center window → Tools → Reload token, or reopen the window. The token lives at `~/.local/state/packet-tracer-mcp/bridge_token`.

The lab has one 2911 router named **R1**, created through the API. The lab file isn't saved; if PT was restarted, recreate it:

```bash
../.venv/bin/python pt_send.py 'var lw=ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();var d=ipc.network().getDevice(lw.addDevice(0,"2911",250,200));d.setName("R1");if(d.isBooting&&d.isBooting())d.skipBoot();reportResult(d.getName())'
```

## Measured facts (PT 9.0.0, macOS)

1. `device.enterCommand(cmd, mode)` returns `{first: status, second: output}`: 0 ok, 2 invalid, 4 not implemented. Mode `"global"` resets to global config; `""` keeps the current sub-mode.
2. PT does **not** auto-exit a sub-mode for a top-level command, unlike real IOS. Apply by structure: top-level lines in `"global"`, indented lines in `""`.
3. **Spike 2 PASSED (2026-12-01): restores don't disturb a student, if they never send `end`.** `spikes/spike_halftyped.py`: the "student" types `description half` into con0 char by char (`cl.enterChar`, the CLI tab's buffer), a restore runs via `device.enterCommand`, then the student types ` typed-ok` + Enter. Both variants: the line landed on Gi0/0, the prompt stayed `R1(config-if)#`, and the restore applied and undid cleanly. **With `end`, IOS prints `SYS-5-CONFIG_I` into the student's console ~1 s later; without `end`, nothing.** Rule: restores never send `end`. Also measured: an unknown word at `R1#` (even `end`) starts a hostname lookup that freezes con0 and drops input until Ctrl+Shift+6 (`cl.enterChar(30,0)`). The engine must never type into con0; console recovery sends Ctrl+Shift+6 first. Residual: the student input was simulated via `enterChar`, not physical keys; the earlier partial run below used real keystrokes for polling.
   Earlier partial run (real keystrokes, another session): (2026-12-01, real keystrokes via computer use put con0 at `R1(config-if)#` on Gi0/0): 50/50 API polls ok (7–18 ms), prompt stayed `R1(config-if)#` on every poll and after the restore (readable via `getCommandLine().getPrompt()`), restore landed on Gi0/1, config hash changed once. But the restore's `end` printed `%SYS-5-CONFIG_I: Configured from console by console` into the student's console mid-line (old CONFIG_I lines there likely came from spike 1). Still untested: whether a half-typed line survives a restore and the next line lands on Gi0/0. Harness: `spikes/spike_live_console.py`.
4. PT normalizes running-config (`eq 23` → `eq telnet`, vty password shown as `password 7 …`) and always includes default lines (`duplex auto`, `interface Vlan1`, `line con 0`, `license udi`, `ip classless`, …). **Targets must be device captures, never hand-written text.**
5. hier_config traps: numbered ACL undo emits `no access-list 101 <line>`, which deletes the **whole** ACL in IOS. Restoring a lost first line appends it at the end (wrong order). Named ACLs with sequence numbers are fine. Diffing hand-written text produces bogus `no` lines PT rejects.
6. Mats2208's apply tool always runs `write memory`. His `pt_backup_config` reads startup-config only and splits on commas. Neither is usable as our snapshot source.
7. Early round-trip runs reported a false "9/9" (mistakes had been rejected, baseline corrupted, request IDs reused). Keep that story for the README's honesty section.

## Status

- Done: idea and scope, Fable plan, bridge working, console-clash test (simulated), harness fixes (unique request IDs, `JSON.stringify` replies).
- Done: **spike 1** (see result below). Re-run with `../.venv/bin/python -u spike_pt_roundtrip.py [case names]`.
- Done: **spike 2** (see fact 3). No computer use or manual typing needed: `cl.enterChar` simulates the student.
- Done: **spike 3 PASSED 3/3** (`spikes/spike_vlans.py`, SW1 = 2960-24TT created via API). **On PT's 2960, VLANs are NOT in running-config** (no `vlan` / `name` lines at all), so a snapshot must include the `d.getProcess('VlanManager')` table (number, name) plus port access VLANs (`port.getAccessVlan()`). Restores (structured, no `end`) fixed a deleted VLAN, a renamed VLAN and a port moved to the wrong VLAN, verified by reading both sources back.
- Also measured: `d.enterCommand('show startup-config','enable')` returns the startup-config with real newlines and keeps a comma line intact. That's the fix suggested to Mats2208 for his `pt_backup_config` comma-split bug, which is confirmed reproducible.
- **Upstream bugs: keep a record and fix locally; do NOT post to GitHub** (user, 2026-12-01). Log: `docs/upstream-bugs.md`; patches: `docs/upstream-patches/`. Drafts in `docs/outreach/` stay unposted until the user says otherwise.
- Done: **work package 1** (2026-12-01): `src/ciscopktrewind/{model,parse,normalize}.py`, zero runtime deps. Parser: indentation tree; drops headers (`Building configuration...`, `Current configuration : N bytes`, `Using N bytes`), `!` comments, blank lines, final `end`, never inside a banner; banners are one node (`^C` or a typed delimiter); unclosed banner raises `ConfigParseError`. Canonical = `render(parse(text))`. Snapshot id = `state_digest(config, vlans)` (VLANs included because PT's 2960 keeps them out of running-config). Tests: 31 passing (unit, golden over `corpus/pt-9.0.0/` real captures, Hypothesis properties); a deliberately broken parser was caught by the golden tests. Dev env: `.venv/bin/pip install -e ".[dev]"`, `.venv/bin/python -m pytest`.
- Logo: **final, chosen by the user (2026-12-01)**. Source `docs/brand/logo.svg`, generated by `docs/brand/make_logo.py` (all sizes/colours are named constants at the top); exports `docs/brand/logo-{1024,512,256,128,64}.png` (rendered with `qlmanage`, resized with `sips`). Design: macOS squircle tile, black disc of white 1s/0s set like Terminal (SF Mono Regular, natural spacing, line height 1.19), thick system-green ring arrow counter-clockwise, big double head (right head on top, casting a shadow onto a deeper left head), even shaft, 14 px gap at the tail, one two-stop gradient. Caveat: the SVG uses SF Mono by name, so off-Mac it falls back to another monospace font; the PNGs are the stable form. Check SF Mono's license before converting its glyphs to outlines for public use.
- Git: `git init` done, **nothing committed yet** (ask the user first).
- Done: **work package 2** (2026-12-01): `src/ciscopktrewind/rules/ios.py` (IOS semantics as data: single-valued settings overwrite instead of negating; numbered ACLs and named ACLs rebuild as ordered lists; OSPF/EIGRP `network` order only matters when ranges overlap; physical interfaces, Vlan1 and lines are never deleted; banners retyped with a delimiter not in the text, because typing ^C garbles them on PT; dangerous commands such as reload/erase/copy/do/write/end are refused) and `src/ciscopktrewind/plan.py` (`plan`, `to_commands`, `diff_is_empty`, `UnsafePlanError`). Phases: 1 remove inside containers, 2 remove global, 3 add global, 4 add inside containers, so references are removed before definitions and added after them. Never sends `end`. VLAN table diffs included.
- **Proof on real PT (2026-12-01): 15/15 restored, 0 fail, 0 void, one single run** (`spikes/proof_planner_pt.py`, output `docs/proof-2026-12-01-planner-pt.txt`): spike 1's 12 mistakes (including the 3 hier_config failures) plus changed banner, extra ACL applied to a port, wrong description. 3 cases are equivalent but not text-identical (PT reorders interface lines); the equivalence check is our own planner, so the verifier (WP4) must report exact and semantic match separately.
- Tests: 64 passing (`.venv/bin/python -m pytest`), pyflakes clean.
- Done: **work package 3** (2026-12-01): `src/ciscopktrewind/store.py` + `src/ciscopktrewind/redact.py`. Store: root `$CISCOPKTREWIND_HOME` (absolute only) > `$XDG_STATE_HOME/ciscopktrewind` (absolute only) > `~/.local/state/ciscopktrewind`; refuses a non-empty folder that isn't ours (marker `.ciscopktrewind-store`); dirs 0700, files 0600; symlinks refused everywhere; content-addressed `snapshots/<state_digest>.json` with a checksum over every field; append-only `history.jsonl` (a half-written last line is ignored and repaired); unique temp files (`mkstemp`) and atomic replace; corrupt files are rewritten on save; every malformed case raises `CorruptSnapshotError`; ids validated as hex (prefix of 6 or more chars allowed); device key = sha256(model, serial) so a hostname change is the same device; `latest()` reports the latest sighting; `export()` redacts by default; `Snapshot.config_text` is excluded from its repr. Redaction: 19 IOS secret syntaxes, any spacing or case, `no`/`default` forms, options like `level 15`, values with spaces hidden to end of line, banner text skipped via the parser's shared `banner_start`, unclosed banner fails closed, idempotent. Corpus guard (`corpus/allowed-secrets.txt`): scans every corpus file line by line and reports file:line plus a sha256 prefix, never the value.
- Security review (one Fable reviewer, 2026-12-01) found 11 issues; all reproduced and fixed test-first except **Windows**: file modes aren't enforced there (relies on profile permissions; documented in `store.py`). Revisit before Windows support, since many PT students use Windows.
- Tests: 156 passing, pyflakes clean.
- Done: **work package 4** (2026-12-01): `verify.py` (status verified/mismatch/rejected/unverified; reports `exact` and `semantic` separately; residual commands redacted), `apply.py` `restore()` (refuse wrong device by model+serial; safety snapshot first; imported snapshots need `confirm_imported`; dry run; re-read before typing and refuse if the device changed; type the plan; read back and verify; never claims success without verify; VLANs are planned only when BOTH sides have a table, so a pasted snapshot never deletes VLANs), `transports/__init__.py` (Transport protocol, DeviceState, CommandResult), `transports/pt.py` (PTTransport over an injected `send_and_wait`, never imports packet-tracer-mcp, JS values via json.dumps, unsafe names refused, stops at the first rejected command, chunks), `transports/paste.py` (paste-ready text with configure terminal / exit / end; secret lines left out unless --show-secrets), `cli.py` (`ciscopktrewind snapshot|history|show|diff|plan`, paste mode; installed as a console script).
- **Proof on real PT (2026-12-01)**, `spikes/proof_restore_pt.py` → `docs/proof-2026-12-01-restore-pt.txt`: R1 with 3 simultaneous mistakes → verified, exact; SW1 deleted VLAN + port in wrong VLAN → verified, exact; dry run typed nothing; foreign snapshot refused.
- Decision (user, 2026-12-01): **optional extra `ciscopktrewind[pt]`** (`packet-tracer-mcp>=0.12,<0.13`, pinned because we use his non-public bridge modules).
- Done: **WP4b** (2026-12-01): `transports/pt_bridge.py` `connect()` uses an already-running bridge (e.g. his MCP) or hosts his `PTCommandBridge` itself, waits for PT's extension, and stops a hosted bridge on exit; a 401 means a foreign token; a missing extra gives a one-line install hint; the token is never stored, printed or logged. CLI: `ciscopktrewind pt snapshot|history|restore|watch` (restore shows the plan, asks `yes` or needs `--yes` off a terminal, `--dry-run`, `--confirm-imported`; watch polls about every 1 s, saves on change, reports a bridge blip once and keeps going). Dry runs save nothing and work for imported snapshots; the safety snapshot is saved only right before typing.
- **Proof on real PT** (`spikes/proof_cli_pt.py` → `docs/proof-2026-12-01-cli-pt.txt`): pt snapshot → pt watch caught a student breaking R1 within 1 s → history → restore --dry-run → restore --yes → **verified, identical**; with no bridge running, ciscopktrewind hosted its own, PT connected in about 2 s, and the bridge was stopped afterwards.
- **Talking to PT now:** just run `.venv/bin/ciscopktrewind pt ...` (no spike bridge needed). The spike scripts still use `pt_bridge_server.py`.
- Tests: 219 passing, pyflakes clean.
- Done: **WP5** (2026-12-01): `proof/run_pt.py` (library-based proof suite: 22 fixed mistakes + random combos with conflicts excluded; pass/fail/void; writes `proof/results/<date>-seed<S>-n<N>.md` with PT build, OS, Python, seed and every trial; leaves the lab as found). **Result: 82/82 verified, 0 fail, 0 void (seed 7, 60 random), 64/82 text-identical** (`proof/results/2026-12-01-seed7-n60.md`). `docs/adr/0001..0010` + index; README rewritten (problem, demo, proof, why it's hard, install/use, safety, limitations, honest history, thanks, not affiliated with Cisco); `AI_USAGE.md`; `.github/workflows/tests.yml` (ubuntu+macos, Python 3.11-3.13, offline tests + pyflakes; verified in a clean venv without the pt extra: 219 passed).
- README rewritten short and tool-focused (2026-12-01, user found the long one hard to read); detail moved to `docs/how-it-works.md`. Demo GIF `docs/demo/demo.gif` (0.52 MB, 19 s) replays a real recorded PT session (`docs/demo/session.json`); re-record with `docs/demo/record_session.py`, render with `docs/demo/render_demo.py` (Pillow + matplotlib for the free DejaVu fonts, dev only). Logo PNGs are transparent via `docs/brand/export_png.py`.
- LICENSE: MIT, `Copyright (c) 2026 djhizon` (user, 2026-12-01).
- **Open before publishing:** first commit (ask); GitHub repo creation and push (ask); PyPI release (later); integration issue/PR for Mats2208 (drafts in `docs/outreach/`, not to be posted until the user says so); reminder to turn computer use off at the end (see that section).

## Requirement for everything from here on (user, 2026-12-01)

**Complex inside, easy to install, operate and use.** Designs are judged against this:
one-line install for students (pipx, no venv/cloning); one `setup` command that checks Packet Tracer,
installs the extension and confirms the connection in plain words; one command to start watching the
whole open lab (no device names); undo without memorising ids (e.g. `undo R1`); Windows support.

## Next features (APPROVED 2026-12-01 with all recommendations; build order: 0.1 = H1-H4 + C1-C3, 0.2 = A-G, 0.3 = K + L)

Also requested: **undo for every Packet Tracer interaction**. Plan (designed, awaiting go): `docs/plan-all-in-one.md` (undo vs rewind, full catalogue, save points, easy path, decisions, build order). PCs/servers have serial numbers (PC1 `PTT0810XQ31`), so device identity works for them.

### CLI session log

User wants: (1) a full CLI session log per device (every command and response, timestamped, redacted); (2) "what did I type that broke it" (each config-change snapshot linked to the commands typed since the last one); (3) startup-config tracking (write memory of a broken config, erase startup-config, reload). Gaps must be flagged, never hidden. Design will be in `docs/plan-cli-log.md`.

Measured (spike 4, `spikes/spike_console_buffer.py`, PT 9.0.0, R1):
- `d.getCommandLine().getOutput()` = the CLI tab's text: prompts, echoed commands, responses, `% Invalid input detected at '^' marker.` errors. Reading is passive.
- Buffer cap is about 10,000 chars; when exceeded it trims from the front down to about 5,400-5,700. One `show running-config` is about 1,500. Long output pauses at ` --More-- `. No timestamps in the buffer.
- `cl.getCommandInput()` = the half-typed line; `cl.getPrompt()`, `cl.getMode()`.
- `getUserHistory/getConfigHistory/getCurrentHistory` (size 10) return opaque objects: NOT explored (enumerating native PT objects can crash PT; the lab is unsaved). `cl.registerObjectEvent` exists but the argument signature is unknown.
- `show startup-config` via `device.enterCommand` (doesn't touch the console); `d.getUpTime()` grows (reload reset not yet measured).

### All-in-one undoer: measured (spike 5, `spikes/spike_gui_state.py`, PT 9.0.0, 2026-12-01)
Lab now also has **PC1 (PC-PT)** on SW1 Fa0/3 and **SRV1 (Server-PT)** on SW1 Fa0/4 (both static, 192.168.1.50 / .10).
- Host settings read via port getters (IP, mask, DHCP flag, MAC, IPv6, link) and `getProcess('HostIpProcess').getDefaultGateway()`. **DNS getter unknown** (`port.getDnsServerIp` returns null; setter exists).
- GUI-style changes then restore by writing old values back, each read back identical: wrong IP, wrong gateway, DHCP on then static again, cable unplugged then `lw.createLink(...)` with the same ports and cable type.
- Server DHCP pool (`DhcpServerMain.getDhcpServerProcessByPortName`) edited then restored. Other services are in Mats2208's `service_js.py`, not measured.
- Topology readable: devices (name, model, x, y) and links (both ends, cable type). Ignore the hidden "Power Distribution Device0".

### S12 save points: PASS with a different call (2026-12-01, `spikes/spike_save_points.py` + inline runs)
- `aw.fileSaveAsNoPrompt(path,false)` **retargets the active file** to `path` (FAIL: the student's next Ctrl+S would go to our copy). Never use it for checkpoints.
- **`aw.fileSaveToBytes()`** returns the whole lab as a JS Array of signed bytes (60 KB lab: 0.3 s) and **leaves the active file unchanged**. Silent save points = these bytes written by us into the private store. Bridge reply cap is 1 MiB: big labs need chunking.
- `aw.fileOpenFromBytes(...)` exists but rejects every argument shape tried: unusable.
- Rewind = write the checkpoint to a **copy** file, then `aw.fileOpen(copy)` → `"0"` (OK) in 0.7-1.5 s; the active file becomes the copy; the bridge stays connected.
- `fileOpen` on a lab with **unsaved changes shows no popup and silently discards them**, so taking a save point first is mandatory.
- The .pkt keeps the **running-config** (a running-only route came back), so rewind needs no per-device re-apply, just verify. Serial numbers survive reopen.
- Test lab saved at `labs/test-lab.pkt` (R1, SW1, PC1, SRV1); it's the active file in PT.

### S10 whole-lab read: PASS (2026-12-01, `spikes/spike_lab_read.py`)
One JS call reads every device (IOS run+VLANs for types 0 router / 1 switch / 16 multilayer?, host IP settings otherwise) and every link: 4 devices = 3.5 KB, median 16 ms, p95 52 ms; 19 devices = 6.1 KB, median 41 ms, p95 68 ms. `d.getType()`: 2911=0, 2960=1, PC-PT=8, Server-PT=9. Config-tab echo into the console: NOT tested (needs a human click in the GUI).

## Release 0.1.0: BUILT (2026-12-01), proof 11/11 on PT (`proof/results/2026-12-01-v0.1.md`)
New: `setup`/`status` (`pt_setup.py`: finds PT, installs the pinned v0.12.0 extension sha256 d2ef0372... after asking, manual steps if the folder isn't writable), `start` (whole-lab watcher, `lab.py` Watcher + `PTLab.read_lab`), numbered `history`, `undo [DEVICE|N]` (walks back, skips our own undos and rewound changes), `save`, `rewind [TIME|N]` (silent save points via `fileSaveToBytes`, opens a verified copy, checks routers/switches), save points at start / 30 s after a burst (at most every 5 min) / before undo and rewind, kept last 20 + newest per hour. Windows: store in %LOCALAPPDATA% made private with icacls, junctions refused, experimental CI job; NOT claimed until a real Windows + PT run. ADRs 0011-0012. 262 tests.
Next: 0.2 = CLI session log (plan-cli-log.md, spikes S5-S7 first), then 0.3 = hosts/services/cables precise undo. PyPI release needs the user's PyPI account.

### 0.2 measurements (2026-12-01): S5, S6, S7 all PASS
- S5 (`spikes/spike_console_live.py`): 202 messy keystrokes (typos+backspace, Tab, ?, paging); completed console lines (up to the last newline) were never rewritten: 0 violations.
- S7: one call reading run + console + prompt + uptime for R1+SW1: 6.5 KB, median 14 ms, p95 43 ms. Buffer overflow while polling: 22 trims stitched with the front-trim overlap rule, 0 gaps, 60/60 markers, 0 duplicates.
- S6 (`spikes/spike_startup_reload.py`): **the console must be at `#` (enable) for wr/erase/reload**; an earlier run at `R1>` silently did nothing. `write memory` makes startup equal running; `erase startup-config` prompts `[confirm]`, then startup reads `startup-config is not present`; `reload` prompts `Proceed with reload? [confirm]`. Uptime (`d.getUpTime()`, **milliseconds**) drops to about 0. During boot (about 24 s) `d.isBooting()` is true and running-config reads **empty** (never partial), then full and identical. **Consequence:** `read_lab` must report booting devices as restarting, not drop them, or the watcher would log "removed".

## When the project is finished: remind the user to turn computer use off

The user asked to be reminded. Things they turned on for this project:
- Settings → Capabilities → **Enable computer use**: off.
- Settings → Advanced → **Chat and Cowork unified**: back to off, if they don't want it otherwise.
- macOS System Settings → Privacy & Security → **Screen Recording** and **Accessibility**: remove Claude.
- Any per-app permissions granted to Claude (e.g. Packet Tracer).

The org-level "Computer use" toggle in Admin settings was already on before this project; leave it unless they say otherwise.

## Decisions (user, 2026-12-01)

1. **Own diff engine.** hier_config only as a dev/test oracle, never a runtime dependency.
2. **Watcher in v1:** poll running-config and snapshot on change (spike 2 passed).
3. **Contact Mats2208 now**, with spike 1 and 2 evidence. Draft: `docs/outreach/mats2208-issue.md`. Posting it needs the user's OK on the final text.

## Spike 1 result (2026-12-01, PT 9.0.0, 2911, hier_config 4.0.0 as undo engine)

**9 / 12 pass, 3 fail, 0 void.** Baseline: device capture, 45 canonical lines, hash ed255f8ad15c. One run hit a bridge blip (a PT call timed out); the 5 affected cases were re-run cleanly.

- PASS: shutdown wrong port; removed OSPF network; changed interface IP; ACL wrong direction; removed whole OSPF process; extra static route; deleted ACL still applied; changed vty password (`password 7 <hash>` re-entry works on PT); deleted DHCP pool.
- FAIL, **security-relevant**: numbered ACL, added line. Undo `no access-list 101 deny ip any any` deleted the WHOLE ACL 101 on PT; the interface then filters nothing. Needs the section-replacement rule.
- FAIL: numbered ACL, lost first line. Re-added at the end, so telnet is no longer blocked. Same rule.
- FAIL, cosmetic: wrong OSPF wildcard. Correct line restored but in a different position. Needs a rule decision on whether order is significant for OSPF `network` statements (it can be when ranges overlap).

Takeaway: supports decision 1 (own engine). Common cases work; numbered ACLs fail dangerously.

Operational note: the bridge can drop briefly (the bridge log showed "waiting for PT" then "PT connected"). The real tool must retry or resume and never treat a timeout as a result.

## 0.2 CLI session log: built and proven (2026-12-01, not committed yet)

- New: `console.py` (stitch + parse, hash-only resume cursor), store console log (`labs/<lab>/console/<day>.jsonl`,
  redacted before writing; damaged lines skipped, never blocks), one-call read with console/uptime/startup/booting,
  watcher attribution (`you typed ...` / `changed outside the CLI tab` / `cause unknown: some CLI text was lost` /
  `loaded from startup-config by the reload`), reload + startup-config events, `ciscopktrewind log`, `start --no-log`.
- Fixed on the way: lab-level store writes now claim the store root (a fresh store could refuse itself).
- Measured: PT cuts ~6,000 chars when the console buffer passes ~10,000 (6,011-6,068); used only to pick between
  overlaps when output repeats. PT strips `--More--` once paging continues; while paused it is an unfinished line.
  Switches print a log message on its own line and the typed echo on the next line, without a prompt.
- Proof: `proof/run_v02.py` -> 11/11 (`proof/results/2026-12-01-v0.2.md`): 102 commands on R1+SW1 (plan said ~150),
  4 buffer trims, typos, a secret, write/erase/write, reload with an unsaved change. Earlier runs failed only on the
  harness (pager eating a letter; a retry re-sending a command), each time the log matched what the device received.
- Open risk: Packet Tracer sometimes stops answering bridge calls for 30-60 s under load (seen in 3 of 5 runs),
  then runs the queued call late. The watcher survives it and flags console gaps, but changes during a stall get
  "cause unknown", and an unsaved change made and lost inside one stall can't be kept. Needs a spike (S13): cause,
  frequency with/without a second client (e.g. Mats2208's MCP), and whether shorter reads help.

## 0.3 spikes S8/S9 (2026-12-01)

- Reflection works: `for (k in obj)` + `Object.getOwnPropertyNames(prototype chain)` lists real PT methods.
  Full lists saved in `docs/pt-api-methods.json` (`spikes/spike_s8_reflect.py`).
- S8 PC DNS: `pc.getProcess('DnsClientProcess').getServerIp()` / `setServerIp(ip)` (not on the port).
- S9 (`spikes/spike_s9_roundtrip.py`): 34/34 settings change, read back, and restore EXACTLY on PT 9.0.0:
  PC IP+mask, gateway, DHCP flag, DNS server, IPv6 enabled / auto-config / address list, firewall v4/v6,
  MTU, bandwidth/duplex auto, MAC, port power, device name, position, power; server DNS service + A/CNAME
  records (`getRrFromNameServerDbAt(i)` -> {name, ipAddress|hostName, pduType DnsRrA|DnsRrCname}),
  HTTP/HTTPS on/off, page contents, FTP on/off + users (name, password, permissions), SMTP/POP3 on/off,
  email domain, NTP on/auth/key/md5, Syslog on, TFTP on, RADIUS port.
- Web pages listable: `getProcess('FileManager').getFileSystem('http:')` -> getFileCount/getFileAt(i).getName().
  `ftp:` and `tftp:` file systems list too (35 files each).
- Email accounts: `getAllEmailAcctAsStrings()` -> "user:password,..."; `addUser` returns false if it exists;
  NO remove method found -> removing an added account = rewind only.
- Not reachable: AAA client list (Radius/Tacacs processes expose only the RADIUS port), desktop firewall
  rules (only on/off), IoT registration, wireless client security -> rewind only.

## 0.3 spike S14: canvas (2026-12-01, spikes/spike_s14_canvas.py + follow-up)

- Cables: lw.createLink / lw.deleteLink round-trip exactly for straight (8100) and cross (8101). Console: created
  with 8108, reads back as "8102"; createLink(...,8102) FAILS. port.deleteLink() also works.
- lw.removeDevice(name): device gone, its cables gone. New devices boot: call d.skipBoot() before commands.
- Copy-paste (file.duplicateDevice): new name "PC9(1)" and a new unique serial. Serials of 2911/2960/3560 end in "-".
- Notes: lw.addNote(x,y,0,text) -> id; getCanvasNoteText / changeNoteText / getCanvasItemX,Y / removeCanvasItem all
  work. Network description: file.getNetworkDescription / setNetworkDescription round-trip.
- Web pages: editing an existing page works (setPageContents); CREATING or DELETING a page fails
  (setPageContents on a new name, fs.addHttpPage/addTextFile/removeFile all refused) -> page add/delete = rewind only.
- file.isActivityFile() detects .pka; aw.isSimulationMode()/isRealtimeMode().
- Real 3560-24PS (type 16): ip routing, SVI, no switchport + ip, trunk encapsulation, channel-group, STP priority,
  OSPF all status 0; before/after configs saved: corpus/pt-9.0.0/mls1-3560.{base,l3}.running-config.txt.

## 0.3 spike S15: multilayer facts (2026-12-01, spikes/spike_s15_3560.py)

- 3560 routed port -> `no ip address` + `switchport`: the duplex/speed lines disappear (port prints bare).
- SVI MAC: PT assigns it (e.g. 0090.2bb9.7301). `mac-address X` on an SVI -> status 2 (rejected); `no mac-address`
  -> status 2; a deleted and recreated SVI keeps the SAME MAC. A recreated SVI prints `no ip address`.
- Bare forms accepted: `no switchport trunk native vlan` (3560 and 2960), `no switchport mode`,
  `no switchport trunk encapsulation`, `no mac-address` on a 2911 interface (and `mac-address X` there works).
- Port-channel: settings typed on Port-channel1 are copied to its members (members print them). A member can be
  changed alone (`switchport mode access` status 0) and then differs from Po1.
- VTP transparent: `vtp domain LAB`, `vtp mode transparent` and `vlan 10` blocks ARE printed in running-config.
- Configs saved: corpus/pt-9.0.0/s15-mls-routed-back.running-config.txt, s15-mls-portchannel.running-config.txt.

## 0.3 connector proof (2026-12-01)

- Our built-in bridge (transports/bridge_host.py, package A) hosts the connection and the pinned v0.12.0
  extension connects to it: `diagnose()` = "Packet Tracer is connected.", requests round-trip.
- spikes/spike_s13c_two_clients.py: 1,000 requests from two clients at the same moment (shared batches):
  0 never answered, 0 misdelivered, 0 wrong reply parsed, in 84 s. (0.2's wrapping: 10 lost + 6 crossed of 80.)

## 0.3 multilayer proof (2026-12-01, proof/run_v03_multilayer.py): 5/5

Real 3560, plans from plan.plan/to_commands typed via enterCommand: base -> l3 (23 commands), l3 -> base
(15), routed -> switchport (4), switchport -> routed (8) all reach the target exactly. A port JOINING a
port-channel afterwards does NOT receive the channel's settings (prints only `channel-group N mode on`;
mode, encapsulation, description, shutdown are not copied), as package H assumed.
PT crash (22:17) and recovery: after a crash PT may need a full quit and reopen before the extension's script
half starts again (it polled with no key until then); after the reopen it connected at once.

## 0.3 engine proof (2026-12-01, proof/run_v03_engine.py): 36/36 on real PT

Real facts/topology/PT/apply code: no phantom changes between two reads; full read complete in 33 ms;
22/22 PC and server settings undone exactly (IP, gateway, DNS, static->DHCP, IPv6, firewall, MTU, port power,
DNS records/alias/service, FTP users, web page, HTTP off, NTP, Syslog, email domain, RADIUS, DHCP pool add/edit);
11/11 canvas (cable unplug/plug, rename, move, power, device add + cable, console cable, notes add/change/remove,
description). Found on the way and fixed: PT crash on HttpServer.getPage with HTTP off (never call it unless
enabled); getCanvasNoteIds also returns 2 empty "notes" per cable (port labels, ids change on re-cable) -> skipped;
a re-added note gets a new id -> matched by text.

## 0.3 selftest on real PT (2026-12-01): 31/31

`selftest.run()` on macOS + PT 9.0.0: fast/full reads, save point, adds SELFTEST-PC/SRV, IP, gateway, DNS record,
cable and rename each made, seen, undone and checked, devices removed, rest of the lab byte-identical.
Fixed on the way: the "rest of the lab unchanged" fingerprint treated VlanEntry as a tuple (regression test added).
