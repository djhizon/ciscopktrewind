<p align="center">
  <img src="docs/brand/logo-512.png" width="220" height="220" alt="ciscopktrewind logo">
</p>

<h1 align="center"><b>ciscopktrewind</b></h1>

<p align="center"><b>Undo for Cisco IOS configs.</b> Automatic snapshots of every config change, and a restore that proves it worked.</p>

<p align="center">
  <img src="docs/demo/demo.gif" width="800" alt="Demo: ciscopktrewind watches R1, a student breaks it, ciscopktrewind restores it and verifies">
</p>

## What it does

- **Watches** your routers and switches and saves a snapshot every time a config changes.
- **Rewinds** a device to any snapshot with one command, then reads it back to **prove** it worked.
- Works live in **Cisco Packet Tracer**, or with any IOS device by pasting `show running-config`.

## Install

```bash
pip install -e '.[pt]'      # from a clone; Python 3.11+
```

## Use it with Packet Tracer

Open Packet Tracer with the [MCP Control Center](https://github.com/Mats2208/MCP-Packet-Tracer) extension (Extensions → MCP BUILDER), then:

```bash
ciscopktrewind pt watch R1 SW1             # save a snapshot whenever a config changes
ciscopktrewind pt history R1               # list the saved snapshots
ciscopktrewind pt restore R1 --to 0d335b29 # show the plan, ask, restore, verify
```

Add `--dry-run` to see the plan without changing anything.

## Use it with any IOS device

```bash
ciscopktrewind snapshot working.txt --device R1        # save a show running-config
ciscopktrewind plan now.txt --to 3f9a1c --device R1    # commands to paste back
```

## Safe by default

- Shows you the plan and asks before typing anything.
- Saves the current state first, so a restore can be undone too.
- Never reboots, erases or saves the device.
- Hides passwords and keys unless you ask for them.

## Proven

82 out of 82 restores verified on real Packet Tracer, with up to three mistakes at once. Limits and details: [docs/how-it-works.md](docs/how-it-works.md).

## Thanks

Built on [Mats2208/MCP-Packet-Tracer](https://github.com/Mats2208/MCP-Packet-Tracer). How AI was used: [AI_USAGE.md](AI_USAGE.md).

Licensed under the [MIT License](LICENSE). Not affiliated with Cisco.
