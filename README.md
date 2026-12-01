<p align="center">
  <img src="docs/brand/logo-512.png" width="220" height="220" alt="ciscopktrewind logo">
</p>

<h1 align="center"><b>ciscopktrewind</b></h1>

<p align="center"><b>Undo for Cisco Packet Tracer labs.</b> Break a router, unplug the wrong cable, mistype a PC's IP: ciscopktrewind records every change as you make it, takes back the one you pick (and tells you if a later change has to go with it), and checks it worked.</p>

<p align="center">
  <img src="docs/demo/demo.gif" width="800" alt="Demo: a student breaks R1 in its CLI tab; ciscopktrewind names the command and undoes it">
</p>

## Install

You need Cisco Packet Tracer and Python 3.11 or newer from [python.org](https://www.python.org/downloads/)
(on Windows, tick "Add python.exe to PATH"; the Microsoft Store Python won't work).

```bash
pipx install ciscopktrewind
ciscopktrewind setup        # finds Packet Tracer, installs the extension it needs, connects
```

No pipx yet? Mac: `brew install pipx && pipx ensurepath`. Windows: `py -m pip install --user pipx`
then `py -m pipx ensurepath`. Close and reopen the terminal afterwards. If `ciscopktrewind` is still "not found", run `pipx ensurepath` once more and open a new terminal. (Installed with plain `pip` instead? Then `python -m ciscopktrewind` works too; on Windows `py -m ciscopktrewind`.)

Other ways:

- Latest, not yet released: `pipx install "ciscopktrewind @ git+https://github.com/djhizon/ciscopktrewind"`
- From a clone: `git clone https://github.com/djhizon/ciscopktrewind`, then `pip install .` inside it.

Update with `pipx upgrade ciscopktrewind`. Remove with `pipx uninstall ciscopktrewind`.
`ciscopktrewind status` tells you if everything is connected, and what to run if it isn't.

## Use it

Open your lab in Packet Tracer, then:

```bash
ciscopktrewind start          # watch the lab; leave this window open
ciscopktrewind undo           # undo the last change (or: undo R1, undo 6)
ciscopktrewind redo           # bring back what the last undo took back
ciscopktrewind history        # numbered list of changes and save points
ciscopktrewind rewind         # list save points; then e.g. rewind 18:14
```

More:

```bash
ciscopktrewind save --name "before vlans"     # a save point you can find again
ciscopktrewind rewind "before vlans"          # the whole lab back to it
ciscopktrewind start --background             # keep watching after you close the window
ciscopktrewind stop                           # stop the background watcher
ciscopktrewind log                            # what was typed in the CLI tabs (passwords hidden)
```

## What can be undone

**Undo** takes back one change and checks it. **Rewind** takes the whole lab back to a save point
(it opens a copy of the lab file).

| Change | Undo | Rewind |
|---|---|---|
| Router and switch config (also multilayer switches) | yes | yes |
| PC, laptop and server settings: IP, mask, gateway, DHCP, DNS, IPv6, firewall on/off, MTU, port power | yes | yes |
| Server services: DHCP pools, DNS records, HTTP, FTP users, email domain, NTP, Syslog, RADIUS port | yes | yes |
| Cables plugged or unplugged; a device added, renamed, moved or powered off; notes | yes | yes |
| A deleted device | no | yes |
| Web page created or deleted, email account added, AAA clients, desktop firewall rules, IoT, wireless security | no | yes |
| Leaving VTP transparent mode | no | yes |

A plain `undo` skips device moves; undo a move by its number from `history`.
Use `rewind` for the "no" rows. Each has its own reason:

- Web pages, email accounts, AAA clients, desktop firewall rules, IoT and wireless security:
  Packet Tracer has no way for a program to change them precisely.
- A deleted device can only come back from a save point. `undo` tells you this and points you to `rewind`.
- Leaving VTP transparent mode: a config without `vtp` lines doesn't say whether the switch was
  server or client, so `undo` can't put it back exactly.

## Use it from an AI agent

```bash
claude mcp add ciscopktrewind -- ciscopktrewind mcp
```

The agent gets the tools `status`, `history`, `undo`, `redo`, `rewind`, `save` and `log`. An agent's
plain undo never takes back a command you typed in a CLI tab; it needs that change's number.
Every other command also takes `--json` for scripts.

## Use it with any IOS device

Paste mode works with real routers and switches too. Copy `show running-config` into a file:

```bash
ciscopktrewind snapshot working.txt --device R1        # save it; prints an id like 3f9a1c2b7d04 (the first 6 characters are enough for --to)
ciscopktrewind plan now.txt --to 3f9a1c --device R1    # the commands to paste back
```

## Safe by default

- Shows you what it will do and asks before changing anything.
- Saves the current state first, so an undo or rewind can itself be undone.
- A rewind opens a copy; your own lab file is never overwritten.
- Never types `write memory`, never reboots or erases a device.
- Hides passwords and keys in history, log and `--json` output.

## Tested with

| | Tested | Should work | Won't work |
|---|---|---|---|
| Python | 3.11 to 3.14 | newer | 3.10 or older |
| Packet Tracer | 9.0.0 (macOS) | 8.2 and newer | before 8.2 |
| PT extension (MCP Control Center) | v0.12.0 (installed by `setup`) | | any other build: `ciscopktrewind setup --repair` |
| macOS | real Packet Tracer proof runs | | |
| Windows | tested in CI | needs a real Packet Tracer run | Microsoft Store Python |
| Linux | | not tested on real Packet Tracer yet | |

`ciscopktrewind status` checks your computer against this table and prints the fix for anything that's off.

## Proven

All on real Packet Tracer 9.0.0:

- 33 of 33 settings, services and canvas changes undone and read back exactly as before (36 of 36 checks in the run).
- 82 of 82 router and switch restores verified: 22 common mistakes plus 60 random trials with up to three mistakes at once.
- 4 of 4 multilayer switch plans reached their target exactly on a real 3560 (5 of 5 checks).
- 11 of 11 checks on the CLI log: 102 typed commands, none lost, the secret never stored.
- 31 of 31 built-in self-test checks (add two devices, change, undo and check them, remove them; the rest of the lab unchanged).
- 1,000 requests from two programs at once: none lost, none delivered to the wrong one.
- A 31-device lab watched for an hour while a "student" made 468 changes and a second program read the lab 6,039 times: every change recorded, none duplicated or mislabelled, no lost replies, 99% of reads under 0.6 s.

How it works and its limits: [docs/how-it-works.md](docs/how-it-works.md).

## Thanks

Built on [Mats2208/MCP-Packet-Tracer](https://github.com/Mats2208/MCP-Packet-Tracer). How AI was used: [AI_USAGE.md](AI_USAGE.md).

Licensed under the [MIT License](LICENSE). Not affiliated with Cisco.
