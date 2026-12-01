<p align="center">
  <img src="docs/brand/logo-512.png" width="220" height="220" alt="ios-rewind logo">
</p>

<h1 align="center"><b>ios-rewind</b></h1>

<p align="center"><b>Undo for Cisco IOS configs.</b> Automatic snapshots of every config change, and a restore that proves it worked.</p>

Networking students type commands into routers, and one typo can quietly break a whole lab: a port shut down, an ACL in the wrong direction, an OSPF network gone. IOS has no undo, Packet Tracer doesn't show what changed, and nobody saved the config that worked. ios-rewind watches the device, keeps every state, and takes it back with one command, then reads the device again to check.

```
$ ios-rewind pt watch R1
17:48:21 R1: starting point saved as 0d335b293196
17:48:24 R1: 3 change(s), e.g. no access-list 101  -> saved 5fb0605e9e35

$ ios-rewind pt restore R1 --to 0d335b29 --yes
To bring R1 back to 0d335b293196 (2026-12-01T09:48:20Z, pt snapshot):
  interface GigabitEthernet0/1: no shutdown
  no access-list 101
  access-list 101 deny tcp any any eq telnet
  access-list 101 permit ip any any
verified: identical (safety snapshot 5fb0605e9e35)
```
<sub>Real output from Cisco Packet Tracer 9.0 ([docs/proof-2026-12-01-cli-pt.txt](docs/proof-2026-12-01-cli-pt.txt)).</sub>

## Proof

On real Packet Tracer 9.0.0 (2911 router, 2960 switch), 22 fixed student mistakes plus 60 random combinations of up to three at once:

**82 restored and verified, 0 failed, 0 void.** 64 of them came back text-identical; the other 18 are the same configuration with lines the device reordered. The verifier reports those two separately ([ADR 5](docs/adr/0005-verify-exact-and-semantic.md)). Full table, PT build and seed: [proof/results/2026-12-01-seed7-n60.md](proof/results/2026-12-01-seed7-n60.md). Rerun it yourself with `python proof/run_pt.py --random 60 --seed 7`.

The core library has no dependencies, and 219 offline tests (unit, golden captures from real devices, property-based) run in CI.

## Why "undo" is harder than it looks

Each of these was measured on a real device before the code was written (spikes in [`spikes/`](spikes/), decisions in [`docs/adr/`](docs/adr/)):

- **Pasting the old config back doesn't undo anything.** IOS merges it: bad lines you added stay.
- **A generic text diff makes dangerous undos.** Undoing an added ACL line with `no access-list 101 <line>` deletes the *whole* ACL, so the port filters nothing. Re-adding a lost first line puts it at the end, so the rule never matches. hier_config, a well-known config diff library, did both in our first test.
- **Order matters, sometimes.** ACLs are first-match lists; OSPF `network` lines only care about order when ranges overlap.
- **Some state isn't in the config.** On Packet Tracer's 2960, VLANs don't appear in `show running-config` at all, so a config-only snapshot silently misses a deleted VLAN.
- **The student may be typing.** The watcher and the restore must not disturb a half-typed command. They don't, as long as a restore never sends `end` (which prints a log line into the student's console).
- **Packet Tracer is not quite IOS.** It rejects a global command typed inside a sub-mode, and it garbles a banner retyped with the `^C` it displays.

## Install

```bash
pip install ios-rewind              # paste mode: works with any IOS device
pip install 'ios-rewind[pt]'        # adds live Packet Tracer commands
```

Not on PyPI yet: for now, `pip install -e '.[pt]'` from a clone. Python 3.11+.

## Use

**Live Packet Tracer.** Open Packet Tracer with [Mats2208's MCP Control Center](https://github.com/Mats2208/MCP-Packet-Tracer) extension (Extensions → MCP BUILDER). ios-rewind uses its bridge if the MCP is running, or hosts one itself.

```bash
ios-rewind pt watch R1 SW1                  # snapshot whenever a config changes
ios-rewind pt history R1
ios-rewind pt restore R1 --to 0d335b29      # shows the plan, asks, types it, verifies
ios-rewind pt restore R1 --to 0d335b29 --dry-run
```

**Paste mode (any IOS device, no Packet Tracer).** Save a `show running-config`, then get the exact commands to paste back:

```bash
ios-rewind snapshot working.txt --device R1
ios-rewind plan now.txt --to 3f9a1c --device R1    # paste the output into the CLI
ios-rewind diff now.txt --to 3f9a1c --device R1
```

## Safety

- Restores refuse a snapshot from a different device (model + serial), save the current state first (so a restore can be undone), re-read the device just before typing and stop if it changed, and never report success without reading the device back.
- Pasted snapshots need explicit confirmation; a pasted config without a VLAN table never deletes VLANs.
- Plans can't contain `reload`, `erase`, `copy`, `write`, `do` or `end`, whatever a snapshot says.
- Snapshots hold password hashes, so they live in a private store (`~/.local/state/ios-rewind`, owner-only, checksummed, symlinks refused). Everything shown, exported, diffed or pasted hides secrets unless you pass `--show-secrets`.

## Limitations

- Proven on Packet Tracer 9.0.0 with a 2911 and a 2960 only. Real IOS, other models and other PT versions aren't tested yet.
- Covers the CCNA basics measured above: interfaces, IP, static routes, OSPF, ACLs, DHCP pools, VLANs, banners, line passwords. Other features fall back to generic line rules and may need their own.
- Config-only: cabling, modules and anything outside running-config (plus the VLAN table) can't be restored. Save the `.pkt` for that.
- Can't undo `reload`, `erase`, or deleted crypto keys.
- Rebuilding an ACL leaves the port without that ACL for a few commands.
- On Windows the snapshot store doesn't set file permissions; it relies on your user profile's.
- `ios-rewind[pt]` uses non-public parts of packet-tracer-mcp, so it's pinned to 0.12.x.

## How it was built

The honest history is part of the project:

- The first round-trip test reported **9/9 restored. It was false.** The mistakes had been rejected, the baseline was corrupted and replies were mismatched. Every later check requires the mistake to apply, uses a verified baseline, and counts "void" trials separately.
- An independent security review of the snapshot store and redaction found **11 problems** (for example, a banner typed with two spaces leaked the next line's `enable secret`). All were reproduced and fixed test-first.
- A test caught a restore path that would have **deleted every VLAN** on a switch when restoring a pasted config. Fixed before it ever ran on a device.

Design: [docs/architecture-plan.md](docs/architecture-plan.md) and [docs/adr/](docs/adr/). How AI was used: [AI_USAGE.md](AI_USAGE.md).

## Thanks

- [Mats2208/MCP-Packet-Tracer](https://github.com/Mats2208/MCP-Packet-Tracer), whose bridge makes live Packet Tracer possible. Problems found in it are recorded in [docs/upstream-bugs.md](docs/upstream-bugs.md).
- [hier_config](https://github.com/netdevops/hier_config), the reference our planner was measured against.

Licensed under the [MIT License](LICENSE).

Not affiliated with Cisco. Cisco, IOS and Packet Tracer are trademarks of Cisco Systems.
