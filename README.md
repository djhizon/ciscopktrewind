<p align="center">
  <img src="docs/brand/logo-512.png" width="220" height="220" alt="ciscopktrewind logo">
</p>

<h1 align="center"><b>ciscopktrewind</b></h1>

<p align="center"><b>Undo for Cisco IOS configs.</b> Automatic snapshots of every config change, and a restore that proves it worked.</p>

<p align="center">
  <img src="docs/demo/demo.gif" width="800" alt="Demo: ciscopktrewind watches R1, a student breaks it, ciscopktrewind restores it and verifies">
</p>

## What it does

- **Watches** your whole Packet Tracer lab and records every change.
- **`undo`** takes back one change on a router or switch, then reads it back to **prove** it worked.
- **`rewind`** takes the whole lab back to a save point, including cables, PCs and added or deleted devices.
- Also works with any IOS device by pasting `show running-config`.

## Install

You need Python 3.11 or newer ([python.org](https://www.python.org/downloads/); on Windows tick
"Add python.exe to PATH") and Cisco Packet Tracer. Then pick one way:

**Easiest: one command** (pipx keeps it in its own space and puts `ciscopktrewind` on your PATH)

```bash
pipx install "ciscopktrewind[pt] @ git+https://github.com/djhizon/ciscopktrewind"
```

No pipx yet? Mac: `brew install pipx && pipx ensurepath`. Windows:
`py -m pip install --user pipx` then `py -m pipx ensurepath`. Close and reopen the terminal.

**Or with plain pip**

```bash
pip install "ciscopktrewind[pt] @ git+https://github.com/djhizon/ciscopktrewind"
```

**Or from a clone** (if you want the code)

```bash
git clone https://github.com/djhizon/ciscopktrewind
cd ciscopktrewind
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install ".[pt]"
```

**Then, once:**

```bash
ciscopktrewind setup        # finds Packet Tracer, installs the extension it needs, connects
```

Update: `pipx upgrade ciscopktrewind` (clone: `git pull` then `pip install ".[pt]"`).
Remove: `pipx uninstall ciscopktrewind`. Your history stays in your user folder until you delete it.

## Use it

```bash
ciscopktrewind start        # watch the open lab; leave this window open
ciscopktrewind undo         # undo the last change (or: undo R1, undo 6)
ciscopktrewind history      # numbered list of changes and save points
ciscopktrewind rewind       # list save points; then e.g. rewind 18:14
```

`ciscopktrewind status` tells you if everything is connected.

## Use it with any IOS device

```bash
ciscopktrewind snapshot working.txt --device R1        # save a show running-config
ciscopktrewind plan now.txt --to 3f9a1c --device R1    # commands to paste back
```

## Safe by default

- Shows you the plan and asks before typing anything.
- Saves the current state first, so an undo or rewind can be taken back too.
- A rewind opens a copy; your own lab file is never overwritten.
- Never reboots, erases or saves the device.
- Hides passwords and keys unless you ask for them.

## Proven

82 out of 82 restores verified on real Packet Tracer, with up to three mistakes at once, and 11 out of 11 checks on the full watch, undo and rewind flow. Windows support is built but not yet proven. Limits and details: [docs/how-it-works.md](docs/how-it-works.md).

## Thanks

Built on [Mats2208/MCP-Packet-Tracer](https://github.com/Mats2208/MCP-Packet-Tracer). How AI was used: [AI_USAGE.md](AI_USAGE.md).

Licensed under the [MIT License](LICENSE). Not affiliated with Cisco.
