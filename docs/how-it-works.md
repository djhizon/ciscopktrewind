# How ciscopktrewind works, and how it was proven

The README covers using the tool. This page is the detail behind it.

## Proof

_The proof records dated 2026-12-01 show the tool's earlier name, `ios-rewind`; it was renamed to `ciscopktrewind` the same day. The records are kept exactly as they were run._

On real Cisco Packet Tracer 9.0.0 (2911 router, 2960 switch): 22 fixed student mistakes plus 60 random combinations of up to three at once.

**82 restored and verified, 0 failed, 0 void.** 64 came back text-identical; the other 18 are the same configuration with lines the device reordered. The verifier reports those two separately ([ADR 5](adr/0005-verify-exact-and-semantic.md)). Full table, Packet Tracer build and seed: [../proof/results/2026-12-01-seed7-n60.md](../proof/results/2026-12-01-seed7-n60.md). Rerun it with `python proof/run_pt.py --random 60 --seed 7`.

The core library has no dependencies, and 219 offline tests (unit, golden captures from real devices, property-based) run in CI.

## Why "undo" is harder than it looks

Each of these was measured on a real device before the code was written (experiments in [`spikes/`](../spikes/), decisions in [`adr/`](adr/)):

- **Pasting the old config back doesn't undo anything.** IOS merges it: bad lines you added stay.
- **A generic text diff makes dangerous undos.** Undoing an added ACL line with `no access-list 101 <line>` deletes the *whole* ACL, so the port filters nothing. Re-adding a lost first line puts it at the end, so the rule never matches. hier_config, a well-known config diff library, did both in the first test.
- **Order matters, sometimes.** ACLs are first-match lists; OSPF `network` lines only care about order when ranges overlap.
- **Some state isn't in the config.** On Packet Tracer's 2960, VLANs don't appear in `show running-config` at all, so a config-only snapshot silently misses a deleted VLAN.
- **The student may be typing.** The watcher and the restore must not disturb a half-typed command. They don't, as long as a restore never sends `end` (which prints a log line into the student's console).
- **Packet Tracer is not quite IOS.** It rejects a global command typed inside a sub-mode, and it garbles a banner retyped with the `^C` it displays.

## How a restore runs

1. Read the device. Refuse if the snapshot belongs to a different device (model + serial).
2. Plan the commands with the IOS rules in [`src/ciscopktrewind/rules/ios.py`](../src/ciscopktrewind/rules/ios.py).
3. Read the device again just before typing; stop if it changed (someone is typing).
4. Save the current state first, so the restore itself can be undone.
5. Type the plan, stopping at the first rejected command.
6. Read the device back and verify. Success is never reported without this.

## Safety details

- Pasted snapshots need explicit confirmation, and a pasted config without a VLAN table never deletes VLANs.
- Plans can't contain `reload`, `erase`, `copy`, `write`, `do` or `end`, whatever a snapshot says.
- Snapshots hold password hashes, so they live in a private store (`~/.local/state/ciscopktrewind`, owner-only, checksummed, symlinks refused). Everything shown, exported, diffed or pasted hides secrets unless you pass `--show-secrets`.

## Full limitations

- Proven on Packet Tracer 9.0.0 with a 2911 and a 2960 only. Real IOS, other models and other PT versions aren't tested yet.
- Covers the CCNA basics measured above: interfaces, IP, static routes, OSPF, ACLs, DHCP pools, VLANs, banners, line passwords. Other features fall back to generic line rules and may need their own.
- Config only: cabling, modules and anything outside running-config (plus the VLAN table) can't be restored. Save the `.pkt` for that.
- Can't undo `reload`, `erase`, or deleted crypto keys.
- Rebuilding an ACL leaves the port without that ACL for a few commands.
- On Windows the snapshot store doesn't set file permissions; it relies on your user profile's.
- `ciscopktrewind[pt]` uses non-public parts of packet-tracer-mcp, so it's pinned to 0.12.x.

## How it was built

The honest history is part of the project:

- The first round-trip test reported **9/9 restored. It was false.** The mistakes had been rejected, the baseline was corrupted and replies were mismatched. Every later check requires the mistake to apply, uses a verified baseline, and counts "void" trials separately.
- An independent security review of the snapshot store and redaction found **11 problems** (for example, a banner typed with two spaces leaked the next line's `enable secret`). All were reproduced and fixed test-first.
- A test caught a restore path that would have **deleted every VLAN** on a switch when restoring a pasted config. Fixed before it ever ran on a device.

More: [architecture plan](architecture-plan.md), [decision records](adr/), [how AI was used](../AI_USAGE.md), [problems found upstream](upstream-bugs.md).

## The demo

[`demo/demo.gif`](demo/demo.gif) replays a real session recorded on Packet Tracer ([`demo/session.json`](demo/session.json)); only the typing animation is generated. Re-record with `python docs/demo/record_session.py`, then render with `python docs/demo/render_demo.py`.
