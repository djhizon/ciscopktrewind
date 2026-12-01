# Drafts for Mats2208/MCP-Packet-Tracer (not posted; needs the user's OK)

Two separate issues: a small bug report first, then the integration proposal.

---

## Issue 1 — bug

**Title:** `pt_backup_config` splits config lines that contain a comma

**Body:**

`pt_backup_config` rebuilds the startup-config by splitting `getStartupFile()` on commas (`adapters/mcp/tools/project.py`, `startup.split(",")`). A config line that itself contains a comma is cut in two.

Repro (PT 9.0.0, macOS, 2911, v0.12.0 at bd3bc03):

```
interface GigabitEthernet0/2
 description uplink, to core
write memory
```

`getStartupFile()` split on `,` gives `" description uplink"` and `" to core"`. The backup shows a bogus ` to core` line, and pasting that backup back into a device fails on it. Descriptions, banners, and some `ip sla` / `snmp-server` lines can contain commas.

I haven't found a separator-safe source in the Script Engine yet. One option is `d.enterCommand("show startup-config", "enable")`, which returns the text with real newlines (the same call `show running-config` uses elsewhere in the repo). Happy to send a PR with a failing test first, per CONTRIBUTING, if you'd like.

---

## Issue 2 — proposal

**Title:** Proposal: config history + verified rollback ("undo") via an optional dependency

**Body:**

Hi! I'm building a small standalone library, **ciscopktrewind**, that snapshots IOS running-configs and restores them with verification. The target user is a student who breaks a working lab in the CLI and can't get back: IOS has no undo, and nobody saved the old config. I'd like it to fit your MCP cleanly, so I'm asking before writing any code against it.

**What I've measured on PT 9.0.0 with your bridge** (standalone `PTCommandBridge`, no changes to your code):

- Reading running-config with `device.enterCommand("show running-config", "enable")` does **not** touch the console line. A student sitting at `R1(config-if)#` with a half-typed command keeps their prompt and their line while we poll and restore.
- A restore must **not** send `end`: with it, IOS prints `%SYS-5-CONFIG_I` into the student's console about a second later; without it, nothing appears.
- PT does not fall back from a sub-mode to global for a top-level command (real IOS does), so restores apply top-level lines in `global` and children in `''`.
- Off-the-shelf diffing isn't enough: a generic diff's undo of an added numbered-ACL line (`no access-list 101 <line>`) deletes the **whole** ACL on PT, and re-adding a lost first line appends it at the end. So the library has its own IOS rules (section replacement for order-sensitive lists, non-negatable defaults, etc.) and verifies every restore by re-reading the device.
- Round trip on a 2911 with 12 typical student mistakes: 9 restored exactly with a generic diff engine; the 3 failures are the ACL/ordering cases above, which the library's own rules target.

**Proposed shape (all optional, your call on every part):**

- ciscopktrewind stays a separate package: pure Python, zero runtime dependencies, MIT. It never imports packet-tracer-mcp; it takes a `send_and_wait(js, timeout)` callable, like your use cases do.
- In your repo, a small PR adding an optional extra (e.g. `packet-tracer-mcp[rewind]`) and three tools in their own module: `pt_config_history`, `pt_config_diff`, `pt_config_restore` (restore by snapshot id only, `dry_run` first, replies using your `verified` / `verification` / `rejected_lines` vocabulary).
- Optionally, a best-effort pre-apply snapshot in `IosApplyCheck.send`, so changes your own tools make become undoable too.
- Without the extra installed, the tools return an install hint and nothing else changes. Existing replies stay byte-for-byte the same.
- JS built only with `json.dumps`, tests with hostile names, an offline suite with a fake `send_and_wait`, per CONTRIBUTING.

Two questions:

1. Would you accept an integration like this, or would you prefer it stays fully outside your repo?
2. Your apply path always runs `write memory`. For undo, the last known-good startup-config is useful, so ciscopktrewind won't write memory by default. Is the unconditional `write memory` intentional, or would a flag be welcome?

Thanks for the bridge. Working against it has been a pleasure: the `verified` / `rejected_lines` approach and the measured notes in `rough-edges.md` saved me a lot of time.
