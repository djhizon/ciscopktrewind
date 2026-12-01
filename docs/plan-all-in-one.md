# Plan: undo for everything in Packet Tracer

**Status: APPROVED 2026-12-01 with all recommendations** (user: "go with all your recommendations, start building"):
logs stored already redacted; logging on by default with `--no-log`; save points silent only if S12 passes, else copy-on-save + explicit `save`;
`setup` downloads the pinned, hash-checked extension after asking; Windows built but claimed only after a real-Windows proof run.
Design by the Fable architecture reviewer (2026-12-01), from measurements on the real lab (spikes 4 and 5). It builds on [plan-cli-log.md](plan-cli-log.md) and follows the rule: **complex inside, easy to install and use.**

## In plain words

Two verbs, so it's always clear what will happen:

- **`undo`** reverses **one change**: a typed command, a PC's IP, an unplugged cable. Only that device or cable is touched, and it's checked afterwards.
- **`rewind`** takes **the whole lab back to a save point**, a copy of the lab file Packet Tracer itself saves in the background. It covers everything, including things the tool can't see individually (notes, wireless settings, IoT programs). Your current lab is saved first, so a rewind can itself be rewound.

```
$ ciscopktrewind history
 7  18:16:10  cable PC1 - SW1 removed                  undo 7
 6  18:15:02  PC1 gateway changed (outside the CLI)    undo 6
 *  18:14:00  save point: whole lab                    rewind 18:14
 5  18:13:40  R1: you typed "shutdown" on Gi0/1        undo 5

$ ciscopktrewind undo
Undo one change: only PC1 is touched. PC1's gateway goes back to 192.168.1.1.
Type 'yes' to continue: yes
PC1 is back to how it was at 18:15:01 (checked).
```

## Easy to install and use

```
pipx install "ciscopktrewind[pt]"     # one line
ciscopktrewind setup                  # finds Packet Tracer, installs the extension it needs, checks the connection
ciscopktrewind start                  # watches every device in the open lab; leave the window open
ciscopktrewind undo                   # undo the last change (or: undo R1, undo 6)
ciscopktrewind rewind 18:14           # whole lab back to a save point
```

- `setup` says what it's doing in plain words: "Connected. Your lab has 4 devices: R1, SW1, PC1, SRV1."
- The extension (Mats2208's MCP Control Center) is downloaded only after asking, at a pinned version, and checked against a known hash. If Packet Tracer's folder isn't writable, as on Windows, `setup` prints the three menu clicks instead of asking for admin rights.
- Windows: snapshots live in `%LOCALAPPDATA%\ciscopktrewind`, made private to your user account; output is plain text that every terminal shows correctly.
- Release: published to PyPI so `pipx install` works, tested on clean macOS and Windows machines first.

## What can be undone

**Undo** = precise, per change. **Rewind** = only through a whole-lab save point. **Nothing to undo** = it doesn't change the lab.

| What a student does | How it's covered |
|---|---|
| IOS commands in the CLI tab, routers and switches | **Undo** (works today: 82/82 proven) |
| The IOS Config tab | **Undo** (already caught; labelled "outside the CLI tab") |
| VLANs | **Undo** (works today) |
| `write memory`, `erase startup-config`, `reload` | Noticed; the previous startup-config is kept; running-config can be undone |
| PC/laptop/server IP, mask, gateway, DHCP or static | **Undo** (measured on PC1) |
| PC DNS setting | **Undo** once the right way to read it is found; until then **rewind** |
| PC IPv6, host firewall | **Undo** after a short test |
| Server DHCP pools | **Undo** (measured) |
| Server DNS records, web pages, FTP and email users | **Undo** after a short test each; until then **rewind** |
| Server SYSLOG, AAA, NTP, IoT registration | **Rewind** |
| Cables plugged, unplugged or changed | **Undo** (measured) |
| Device added | **Undo** (removed again, after asking) |
| Device deleted | **Rewind** (a deleted device can't be rebuilt exactly) |
| Device renamed | **Undo** after a short test |
| Device moved on the canvas | **Rewind** |
| Power switched off, modules swapped | **Rewind** in v1 |
| Wireless settings, access points, home routers | **Rewind** |
| Notes, drawings, IoT devices and their programs | **Rewind** |
| Multilayer switches | **Undo** after a proof run on them |
| ASA firewalls, wireless LAN controllers | **Rewind** (not IOS) |
| Ping, browser, command prompt, Simulation mode packets | Nothing to undo |
| Activity Wizard (.pka) instructions and grading | Out of scope |

## Save points (for `rewind`)

- Taken at `start`, before every `undo` and `rewind`, after a burst of changes (at most every 5 minutes), and on `ciscopktrewind save`.
- Kept privately next to the snapshots, each with a checksum; the last 20 plus one per hour.
- A rewind first saves the current lab, then opens a **copy** of the save point named like `My Lab (rewound to 18-14).pkt`. Your original file is never overwritten, and pressing Ctrl+S can't overwrite a save point.
- After opening, each router's and switch's running-config is put back from its snapshot and checked, because reopening a file may boot devices from their saved startup-config.

**S12 result (2026-12-01): PASS.** `fileSaveToBytes` saves silently without changing your active file; a rewind writes a copy and opens it (0.7-1.5 s); the lab file keeps running-configs; opening discards unsaved changes, so a save point is always taken first. The original test was: whether Packet Tracer can save a copy without changing which file you're working on. If it can't, save points are taken only when **you** save your lab, plus an explicit `ciscopktrewind save`. The tool never silently saves your lab under another name.

## Decisions for you

1. **If silent save points aren't possible (S12 fails):** recommended, save points only when you save, plus `ciscopktrewind save`. The tool shouldn't save your lab file without being asked.
2. **Installing the extension:** recommended, `setup` downloads the pinned, hash-checked file **after asking**. The alternative is printing manual steps only.
3. **Windows:** recommended, claim "Windows supported" only after it's proven on a real Windows PC with Packet Tracer. That needs access to one, yours or a friend's.

The CLI-log plan's two decisions (store logs already redacted; logging on by default) still apply.

## Short tests before building

| Test | Question |
|---|---|
| S5–S7 | Console typing, save/erase/reload, speed (from the CLI-log plan) |
| S8 | The right way to read a PC's DNS setting (PCs do have serial numbers: answered) |
| S9 | Each server service: change, read, restore, read again |
| S10 | Devices added or removed, every cable type, whether the Config tab echoes into the console, reading a 20-device lab in one go |
| S11 | Everything on real Windows |
| S12 | Save points without changing your active file; reopening; what survives |

## Build order

| Step | What | Ships as |
|---|---|---|
| H1–H4 | `setup`, `status`, `start`, the lab timeline, `undo`, numbered `history`, Windows | |
| C1–C3 | Save points and `rewind` | **0.1** |
| A–G | CLI session log and startup tracking | **0.2** |
| K1–K3 | PCs, servers, services | |
| L1–L2 | Cables, devices added or removed | **0.3** |
| P | Proof runs on macOS and Windows, decision records, docs | each release |

Each step has offline tests first and keeps today's commands and output unchanged. Every claim in the README comes only from a proof run on real Packet Tracer.

## Honest limits

- A deleted device can only come back through a rewind.
- Device positions, modules and wireless settings are rewind-only in v1.
- Changes made through the GUI can't be tied to typed commands; they're labelled as such.
- Rewinding reopens the lab, so it takes a few seconds, and anything since that save point is undone too (but kept as its own save point).
