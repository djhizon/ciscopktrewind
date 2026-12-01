# Plan: CLI session log, "what did I type", startup-config tracking

**Status: APPROVED 2026-12-01 with all recommendations** (user: "go with all your recommendations, start building"):
logs stored already redacted; logging on by default with `--no-log`; save points silent only if S12 passes, else copy-on-save + explicit `save`;
`setup` downloads the pinned, hash-checked extension after asking; Windows built but claimed only after a real-Windows proof run.
Design by a Fable architecture review (2026-12-01), checked against the code and the console measurements (spike 4, `spikes/spike_console_buffer.py`).

## Requirement for everything from here on (user, 2026-12-01)

**Complex inside, easy to install, operate and use.** Designs are judged against this:
one-line install for students (pipx, no venv/cloning); one `setup` command that checks Packet Tracer,
installs the extension and confirms the connection in plain words; one command to start watching the
whole open lab (no device names); undo without memorising ids (e.g. `undo R1`); Windows support.

## What you'll get

```
$ ciscopktrewind pt watch R1
18:14:29 R1: starting point saved as 0d335b29
18:14:30 R1: you typed "shutdown" on interface GigabitEthernet0/1 -> saved 5fb0605e
18:15:02 R1: startup-config overwritten (write memory); previous one kept as 9a12c3d0
18:16:40 R1: reloaded; unsaved running-config was snapshot 5fb0605e

$ ciscopktrewind pt log R1
18:14:21 R1(config)#interface GigabitEthernet0/1
18:14:22 R1(config-if)#descriptoin typo here
         % Invalid input detected at '^' marker.
18:14:30 R1(config-if)#shutdown
18:14:41 R1(config)#enable secret <redacted>
```

- **Every command and response** typed in each device's CLI tab, with the time window it happened in, including typos and errors.
- **"What did I type that broke it?"** Each saved change names the commands that caused it. Changes made outside the CLI tab are labelled as such.
- **Startup-config and reload tracking:** `write memory` over a working config, `erase startup-config`, and reloads are noticed, and the startup-config they replaced is kept as a snapshot you can restore.
- **Honest gaps:** if Packet Tracer's console buffer dropped text between two reads, the log says so at that point instead of pretending it's complete.

## Two decisions for you

1. **Store the log already redacted** (recommended), or raw like snapshots? Snapshots keep real password hashes because a restore must type them back. The log is never typed back, so it can be redacted *before* it's saved: no secret typed by a student ever reaches disk. The cost is that it's irreversible (no `--show-secrets` for logs).
2. **Logging on by default in `pt watch`** (recommended, with `--no-log` to turn it off), or off unless asked?

Also worth knowing: startup-configs saved as snapshots will show up in `history`, marked as such.

## How it works (short)

- Each poll reads, in **one round trip per device**: running-config, VLANs, the console text, the prompt and the uptime. One read means a typed command can't land on the wrong side of a snapshot.
- The console text is compared with the previous read. New complete lines are split into commands (prompt + text) and responses. The half-typed line and `--More--` pauses are never stored.
- If the old text no longer overlaps the new text (Packet Tracer trims the buffer at about 10,000 characters), a **gap** entry is written. Repeated text that makes the match ambiguous is flagged too.
- Typed secrets are caught by a new command-aware redaction step, which handles prompts in front, abbreviations (`ena s x`), and `do`. It fails closed: anything after a sensitive keyword is hidden.
- The log lives next to the snapshots in the private store (`console/<day>.jsonl`, owner-only), in its own file so the snapshot history format doesn't change. A damaged log line is reported and skipped; the log can never block a snapshot or a restore.
- Startup-config is read at start, every 5th poll, and immediately after `write`/`copy`/`erase`/`reload`. Restores still never write memory (ADR 10); the message tells you to type `write memory` yourself.

## Before building: three more measurements

| Test | What it checks | Pass |
|---|---|---|
| S5 live typing | 200 mixed keystrokes: backspace, Tab, `?`, `--More--` and space | Completed lines never change once read |
| S6 save, erase, reload | `wr`, `erase startup-config`, `reload` on R1 and SW1 | Startup changes are seen, uptime drops on reload, reads during boot fail cleanly or return a full config, PT doesn't crash |
| S7 cost | 300 polls on 2 devices with full buffers, plus a forced trim | 95% of reads under 100 ms; trimmed text reassembles exactly |

## Build order (after the go-ahead)

1. S5–S7 measurements.
2. Console parsing and the typed-secret redactor (pure code, tested offline with recorded buffers).
3. Log storage in the private store.
4. The combined one-round-trip read in the PT connection.
5. Attribution and the new `watch`/`history` wording, plus `pt log`.
6. Startup-config and reload events.
7. Proof run: a scripted student types about 150 known commands (typos, a secret, two buffer trims, `wr`, `erase`, `reload`) on R1 and SW1. We claim it works only if no command is lost or duplicated outside flagged gaps, every change is attributed, the secret never reaches disk, and all three startup events are caught.

The existing tests and output wording stay unchanged wherever no console data exists.

## Risks

- A config read during a reload could be partial and get saved as a real state. This risk already exists today; S6 checks it.
- Prompt detection could misfire on output lines that look like `R1#…`.
- A misspelt keyword (`pasword cisco`) inside line mode isn't caught by redaction.
- Changes made in the GUI can't be attributed to typed commands. They're labelled "changed outside the CLI tab".

## Scope extension under study

The user also wants PCs, servers and changes made through the GUI covered (an all-in-one undoer). That is measured and designed separately; see `docs/plan-all-in-one.md` once it exists.
