# How ciscopktrewind works, and how it was proven

The README covers using the tool. This page is the detail behind it.

## Proof

Every result below was run on real Cisco Packet Tracer 9.0.0 on macOS. The full records are in [`../proof/results/`](../proof/results/). The IOS restore (82 cases) and CLI log records were re-run on the 0.3 code; their headers still say 0.2.0 because the version number was set to 0.3.0 only at release.

- **IOS restore:** 22 fixed student mistakes plus 60 random combinations of up to three at once on a 2911 router and a 2960 switch. **82 restored and verified, 0 failed, 0 void.** 64 came back text-identical; the other 18 are the same configuration with lines the device reordered. The verifier reports those two separately ([ADR 5](adr/0005-verify-exact-and-semantic.md)). Record: [2026-12-01-seed7-n60.md](../proof/results/2026-12-01-seed7-n60.md). Rerun it with `python proof/run_pt.py --random 60 --seed 7`.
- **PC, server and canvas undo:** 36 of 36 checks. 22 PC and server settings and 11 canvas changes were each made, seen by the watcher, undone, and read back exactly as before. Two reads of an unchanged lab showed no false changes, and the full read was complete. Record: [2026-12-01-v0.3-engine.md](../proof/results/2026-12-01-v0.3-engine.md).
- **Multilayer switch (3560):** 5 of 5. Four plans (ip routing, SVIs, routed ports, trunks, a port-channel, STP and OSPF, there and back) typed on a real 3560 reach the target exactly. A fifth check measured that a port joining a port-channel does not get the channel's settings copied. Record: [2026-12-01-v0.3-multilayer.md](../proof/results/2026-12-01-v0.3-multilayer.md).
- **CLI session log:** 11 of 11. 102 commands typed on a router and a switch, with typos, a password, `write memory`, `erase startup-config` and a reload. Record: [2026-12-01-v0.2.md](../proof/results/2026-12-01-v0.2.md).
- **Busy lab:** a 31-device lab watched for 60 minutes while a "student" made 468 changes on 27 devices and a second program read the lab 6,039 times. Every change recorded, none duplicated, none mislabelled as ours, no lost or misdelivered replies, the watcher never stopped; the second program's p99 read time was 558 ms. Record: [2026-12-01-v0.3-soak.md](../proof/results/2026-12-01-v0.3-soak.md) (with a note on one corrected check).

The tool has no dependencies outside Python's standard library. More than 1,400 offline tests (unit, golden captures from real devices, property-based) run in CI on Linux, macOS and Windows.

## Why "undo" is harder than it looks

Each of these was measured on a real device before the code was written (experiments in [`spikes/`](../spikes/), decisions in [`adr/`](adr/)):

- **Pasting the old config back doesn't undo anything.** IOS merges it: bad lines you added stay.
- **A generic text diff makes dangerous undos.** Undoing an added ACL line with `no access-list 101 <line>` deletes the *whole* ACL, so the port filters nothing. Re-adding a lost first line puts it at the end, so the rule never matches. hier_config, a well-known config diff library, did both in the first test.
- **Order matters, sometimes.** ACLs are first-match lists; OSPF `network` lines only care about order when ranges overlap.
- **Some state isn't in the config.** On Packet Tracer's 2960, VLANs don't appear in `show running-config` at all, so a config-only snapshot silently misses a deleted VLAN.
- **The student may be typing.** The watcher and the restore must not disturb a half-typed command. They don't, as long as a restore never sends `end` (which prints a log line into the student's console).
- **Packet Tracer is not quite IOS.** It rejects a global command typed inside a sub-mode, and it garbles a banner retyped with the `^C` it displays.

## The watcher

`ciscopktrewind start` reads the whole open lab about once a second, in one call. Each read covers every router and switch (running-config and VLAN table), every PC, laptop and server, and the canvas.

- **Devices are tracked by key, not by name.** A key is the device's model plus its serial number. A rename is one change, and two devices with the same name never get mixed up. A device with no serial number can be rewound but not undone one change at a time.
- **Two read sizes.** The fast read covers configs, PC settings and the canvas. Every fifth read is a full read that also covers server services (DNS, HTTP, FTP and the rest). On the 4-device test lab a full read took 33 ms.
- **A read that fails or comes back partial is never a change.** The device is marked unread and checked again on the next read.
- **Gaps are written down, not hidden.** If the computer slept, nothing was watching, or Packet Tracer stopped answering, the timeline gets a gap entry such as "The computer was asleep for ...; checking what changed meanwhile." A change found after a gap is marked "cause unknown".
- **Changes made while nothing was watching** are recorded as "unwatched", so undo doesn't silently take them back.
- **Our own changes are not your changes.** Before an undo, redo or rewind, an *intent* entry goes into the timeline. The watcher files the changes it then sees as ours. If Packet Tracer crashes mid-undo, the open intent is reported the next time you run a command.
- **One watcher per lab.** A second `start` says the lab is already being watched. `start --background` keeps watching after the window closes, and `stop` ends it.

## Settings as facts

PCs, laptops and servers have no running-config. Their settings are read as a flat list of facts, for example "default gateway = 192.168.1.1" or "FTP user student exists". Undo writes the old values back, then reads them again to check.

Covered: IP and mask, gateway, DHCP, DNS server, IPv6, firewall on/off, MTU, duplex, MAC, port power and power. On servers: DHCP pools, DNS A and CNAME records, HTTP/HTTPS on/off and page contents, FTP on/off and users, SMTP/POP3, email domain, re-adding a removed email account, NTP, Syslog, TFTP and the RADIUS port. Every setter was first measured on its own: 34 of 34 settings round-tripped exactly (spike S9).

## The canvas

The canvas is read as devices (name, model, position, power) and cables (both ends and the cable type), plus notes and the lab description. Undo covers cables plugged, unplugged or moved to another port; a device added (removed again after asking), renamed, moved or powered off; notes added, changed or removed; and the lab description.

A plain `ciscopktrewind undo` skips device moves, because a bumped icon is rarely what you meant to undo. Undo a move by its number from `ciscopktrewind history`, for example `ciscopktrewind undo 6`.

## How an undo runs

1. Find the change. `ciscopktrewind undo` takes the latest one; `ciscopktrewind undo R1` takes the latest on R1; `ciscopktrewind undo 6` takes number 6 from `ciscopktrewind history`. A typo gets "No device named R11. Did you mean R1?".
2. Read the device again and check it is still in the state that change left it in. If later changes would also be taken back, the preview lists them.
3. Plan the commands or settings. IOS plans use the rules in [`src/ciscopktrewind/rules/ios.py`](../src/ciscopktrewind/rules/ios.py).
4. Show the preview and ask. If `undo` or `undo R1` picks a change more than 6 hours old, it says how old the change is and asks "Undo it anyway?". Picking the change by number skips that question. The plan has an id; `--plan <id>` applies exactly the plan you saw, and nothing else if the lab changed in between.
5. Take a save point, write the intent, and make the change as guarded operations (below).
6. Read back and verify. Success is never reported without this.

`ciscopktrewind redo` brings back what the last undo took back, the same way.

## Guarded operations

Every change ciscopktrewind makes to the lab is one *operation*. These rules make it safe even when Packet Tracer answers late or twice:

- **One call.** The operation checks its guard, makes the change and reads it back, all inside Packet Tracer in a single call. Nothing can happen between the check and the change. A guard is what must still be true: the device's serial, that a port is still free or still linked to the same peer, that a name is still free, a note's text, the config's checksum.
- **Expiry.** Each operation carries a deadline. If Packet Tracer gets it later than that, it does nothing.
- **Ledger.** Packet Tracer remembers the ids of the last 256 operations it ran. If the same operation arrives twice, the second copy gets the first one's result instead of running again.
- **Never re-sent.** If no reply comes back, the operation is not sent again. ciscopktrewind reads the lab and decides from what it sees.
- **Never `end` or `write memory`**, and never anything typed on the CLI tab's line.

## Sealed requests, and why

0.2 sometimes stalled for 30 to 60 seconds. The cause was in how the Packet Tracer bridge batches requests: it runs every queued request in one script, and the reply function each request defined was shared by all of them. With two programs talking to Packet Tracer at once, one request got no answer and another could get the wrong program's reply. Measured with two clients: 10 lost and 6 crossed out of 80 requests.

0.3 seals every request in its own scope and wraps it in a reply envelope that carries the request's id. A reply with the wrong id is dropped, never read as an answer. With sealing, the same two-client test sent 1,000 requests: 0 lost, 0 crossed. The guards above stay in place as a second line of defence.

## The built-in connector

ciscopktrewind talks to Packet Tracer through the MCP BUILDER extension (pinned build v0.12.0, hash-checked). 0.2 needed the `packet-tracer-mcp` package for the bridge between them. 0.3 has its own bridge in the standard library, so `pipx install ciscopktrewind` is the whole install. If a bridge is already running with our token (for example from Mats2208's MCP server), ciscopktrewind uses it; otherwise it starts its own on 127.0.0.1. The token is only sent to that local bridge and is never stored, printed or logged by us.

`ciscopktrewind setup` installs the extension and `ciscopktrewind status` names the one step that is missing: Packet Tracer not running, the extension not enabled, the panel closed, or a bridge with a different token.

## Save points and rewind

A save point is a copy of the whole lab file, taken without changing which file Packet Tracer has open. Save points are taken when watching starts, 30 seconds after a burst of changes (at most every 5 minutes), before every undo and rewind, and when you run `ciscopktrewind save`. `ciscopktrewind save --name before-ospf` makes a named one.

`ciscopktrewind rewind` lists them. `ciscopktrewind rewind 18:14`, `ciscopktrewind rewind 3` or `ciscopktrewind rewind before-ospf` writes that save point to a new copy file and opens it. Your own `.pkt` is left as it was. The rewind then reads the lab and checks configs, settings and the canvas against the save point.

- Packet Tracer drops unsaved changes without asking when it opens a file, so a save point is always taken first.
- A save point from another lab file is refused.
- In a `.pka` activity, undo works but rewind is refused.
- Named save points and the ones you take with `ciscopktrewind save` are kept until you run `ciscopktrewind forget`. The newest 10 "at start" points are kept; other automatic ones are thinned out over time.

## The console log and redaction

`ciscopktrewind log` shows what was typed in each device's CLI tab, with times. The watcher links each config change to the commands typed since the last one ("you typed ..."), or says it came from outside the CLI tab, from a reload, or that the cause is unknown. `start --no-log` turns the log off.

Packet Tracer keeps only about 10,000 characters of CLI text per device and cuts from the front as it fills. New text is found by matching where the old text overlaps the new. If no overlap is found, the log says text was lost. In a measurement while polling, 22 such cuts were stitched with nothing lost.

Passwords and secrets are hidden before anything is written: in the log, the timeline, history, JSON output and the MCP server. Every output line is scanned, not only lines after a recognised prompt. Redaction fails closed: if a line has a sensitive keyword it doesn't fully understand, the value is hidden anyway. Real secret values exist only inside snapshot files in the private store.

## What Packet Tracer can't do: rewind only

Packet Tracer's scripting interface has no way to read or write these. ciscopktrewind says so up front, and a rewind to a save point brings them back:

- a deleted device;
- an email account that was added (there is no remove);
- creating or deleting a web page (editing an existing page is undoable);
- AAA client lists, desktop firewall rules, IoT, wireless security.

## Two Packet Tracer bugs we work around

- **`getPage` crashes Packet Tracer when HTTP is off.** Reading a web page while the server's HTTP service is off kills Packet Tracer. Pages are read only when HTTP is on, checked right before each read, and never touched while it is off.
- **Hidden cable-label notes.** Packet Tracer's list of canvas notes also returns two empty "notes" per cable (its port labels), and their ids change on every re-cable. An empty note is never a student's, so they are skipped. A note you re-add gets a new id, so notes are matched by their text.

## Safety details

- Pasted snapshots need explicit confirmation, and a pasted config without a VLAN table never deletes VLANs.
- Plans can't contain `reload`, `erase`, `copy`, `write`, `do` or `end`, whatever a snapshot says.
- Snapshots hold password hashes, so they live in a private store (`~/.local/state/ciscopktrewind` on macOS and Linux, `%LOCALAPPDATA%\ciscopktrewind` on Windows; owner-only, checksummed, symlinks and junctions refused). Everything shown, exported, diffed or pasted hides secrets. Only `ciscopktrewind show` and `ciscopktrewind plan` accept `--show-secrets`, and `--json` output never includes secrets.
- One undo, redo or rewind runs at a time per lab. Ctrl+C during one waits until the current step returns.
- An AI assistant using `ciscopktrewind mcp` can't undo a change you typed in the CLI unless it names that change's number.

## Full limitations

- Proven on Packet Tracer 9.0.0 on macOS, with a 2911, a 2960, a 3560 and PC and server devices. Windows is tested in CI only, not yet on real Packet Tracer. Real IOS, other models and other Packet Tracer versions aren't tested.
- IOS coverage is the CCNA basics measured above: interfaces, IP, static routes, OSPF, ACLs, DHCP pools, VLANs, banners, line passwords, and the multilayer switch features. Other features fall back to generic line rules.
- The items in "rewind only" above can't be undone one by one.
- Canvas undo checks only its own cable, note, device or description, not the device's whole state. IOS and settings undo do check the whole device.
- Two copies of one template lab share a history, because their devices have the same serial numbers. Rewind still refuses a save point taken from the other file.
- Redaction may hide harmless numbers, such as `tunnel key 5`. Nothing secret leaks; the cost is a hidden number in history and log text.
- Leaving VTP transparent mode can't be undone precisely, because a config without `vtp` lines doesn't say whether it was server or client. Undo says so and points to rewind.
- Can't undo `reload`, `erase`, or deleted crypto keys. Changes not saved with `write memory` before a reload are kept in the history, and undo can bring them back.
- Rebuilding an ACL leaves the port without that ACL for a few commands.
- On Windows the store is in %LOCALAPPDATA%\ciscopktrewind. It is made owner-only once with icacls, as a best effort (`status` reports it if that failed); POSIX file modes are not used there.

## How it was built

The honest history is part of the project:

- The first round-trip test reported **9/9 restored. It was false.** The mistakes had been rejected, the baseline was corrupted and replies were mismatched. Every later check requires the mistake to apply, uses a verified baseline, and counts "void" trials separately.
- An independent security review of the snapshot store and redaction found **11 problems** (for example, a banner typed with two spaces leaked the next line's `enable secret`). Ten were reproduced and fixed test-first. The eleventh, Windows file permissions, is handled with a one-time icacls step and is listed under limitations.
- A test caught a restore path that would have **deleted every VLAN** on a switch when restoring a pasted config. Fixed before it ever ran on a device.
- The 0.2 stall looked like Packet Tracer being slow under load. Measuring it with two clients showed lost and crossed replies instead, which led to sealed requests and guarded operations.
- The 0.3 engine proof found two Packet Tracer problems before it passed: a crash from `getPage` with HTTP off, and cable labels showing up as notes. Both are now worked around (above).

More: [0.3 plan](plan-v03.md), [architecture plan](architecture-plan.md), [decision records](adr/), [how AI was used](../AI_USAGE.md), [problems found upstream](upstream-bugs.md).

## The demo

[`demo/demo.gif`](demo/demo.gif) replays a real session recorded on Packet Tracer ([`demo/session.json`](demo/session.json)); only the typing animation is generated. Re-record with `python docs/demo/record_session.py`, then render with `python docs/demo/render_demo.py`.
