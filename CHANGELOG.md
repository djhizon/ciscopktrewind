# Changelog

All notable changes to ciscopktrewind are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.3.1] - 2026-12-02

### Added

- `ciscopktrewind --version` (or `-V`) prints the installed version.

### Fixed

- The package summary on PyPI and in `ciscopktrewind --help` now describes what the tool does:
  undo for Cisco Packet Tracer labs.

## [0.3.0] - 2026-12-02

The first stable release. Undo for the whole Packet Tracer lab: routers and switches, PCs, servers,
services, cables, devices and notes, plus whole-lab rewind, redo, a log of what was typed, `--json`
and an MCP server for AI agents. It needs nothing but Python: there are no runtime dependencies.
Earlier preview builds (0.1, 0.2) are withdrawn; their stores and histories still load.

### Added

- **Undo for PC, laptop and server settings.** IP address and mask, default gateway, DHCP on or off,
  DNS server, IPv6, firewall on or off, MTU, speed and duplex auto-negotiation, MAC address, port power
  and device power.
- **Undo for server services.** DHCP pools, DNS records and aliases, HTTP and HTTPS on or off,
  web page text, FTP on or off and FTP users, SMTP and POP3, email domain, NTP, Syslog, TFTP and the
  RADIUS port.
- **Undo for the canvas.** A cable plugged in, unplugged or moved to another port; a device added,
  renamed, moved or powered off; notes added, changed or removed; the lab description.
  Undoing an added device asks before removing it. A moved device is undone only by its number
  (`ciscopktrewind undo N`); a plain `undo` skips moves.
- **Multilayer switches** (tested on a 3560): `ip routing`, SVIs, routed ports (`no switchport`),
  trunks, port-channels, spanning tree and OSPF.
- `ciscopktrewind redo` brings back what the last undo took back.
- Named save points: `ciscopktrewind save --name NAME`, then `ciscopktrewind rewind NAME`.
  Named save points are kept until you run `ciscopktrewind forget`.
- `ciscopktrewind start --background` keeps watching after the window closes;
  `ciscopktrewind stop` ends it.
- `ciscopktrewind forget` deletes everything recorded for the open lab.
- `ciscopktrewind mcp` runs an MCP server on stdin and stdout, so an AI assistant can use the tools
  `status`, `history`, `undo`, `redo`, `rewind`, `save` and `log`. An assistant's plain `undo` never
  takes back a change that was typed in a CLI tab, and never one that would take a typed change back
  with it. That needs the change number.
- `--json` on every command except `mcp`, and fixed exit codes: 0 done, 1 failed, 2 bad command line,
  3 nothing to do, 4 Packet Tracer not reachable, 5 refused on purpose, 6 needs `--yes`,
  7 another ciscopktrewind is busy with this lab.
- `undo`, `redo` and `rewind` take `--plan ID`, so what runs is exactly the plan you were shown.
- `python -m ciscopktrewind` works when the `ciscopktrewind` command isn't on your PATH.
- Plain messages for common mistakes, each with the command that fixes it. Some examples:
  `undo R11` answers "No device named R11. Did you mean R1?" (names are not case-sensitive);
  running `start` twice says the lab is already being watched; an old change asks before it is undone;
  the computer going to sleep is noted in the history.
- A `.pka` activity can still be undone, but `rewind` refuses it, because rewinding opens a copy and
  the copy would lose the activity's instructions and scoring.

### Changed

- **Built-in connector.** ciscopktrewind now talks to the Packet Tracer extension by itself.
  `pipx install ciscopktrewind` is the whole install; the `packet-tracer-mcp` package is no longer
  needed. The `[pt]` extra still exists, empty, so older install commands keep working.
- Devices are recognised by model and serial number, not by name. Renaming a device keeps its history.
- Save points: named ones and the ones you take yourself are never deleted; the newest 10 "at start"
  save points per lab are kept.
- The store has a second file format for the new settings. Stores and histories from the preview builds load
  and work as before.
- `history` and `log` work without Packet Tracer running.
- `rewind` with a time that matches more than one save point lists them and asks you to pick, instead
  of choosing one.
- Undoing a router, switch, PC or server setting now first checks that the device is still in the
  state the change left it in, and lists anything else that would go back with it.
- Windows is tested in CI (without Packet Tracer). Tested: Python 3.11 to 3.14 (CI on Linux, macOS
  and Windows); Packet Tracer 9.0.0 with extension v0.12.0, on macOS.

### Fixed

- **The 30 to 60 second "stall" seen in the preview builds.** It was not Packet Tracer being slow. When two requests
  were sent at the same moment, the extension ran them together and every reply came back under the
  last request's id: the other callers never got an answer and waited out their timeout, and a caller
  could get someone else's reply. Each request now runs in its own sealed scope and every reply's id
  is checked. Measured with two clients: before, 10 of 80 requests were never answered and 6 of 80
  got the wrong reply; after, 1,000 requests had 0 unanswered and 0 wrong replies.
- **A Packet Tracer crash is avoided.** Packet Tracer 9.0.0 crashes if a server's web page is read
  while its HTTP service is off. ciscopktrewind only reads pages when HTTP is on.
- Defects found in an audit of the preview builds, all fixed:
  - one failed save point, or one store error, no longer stops `start`;
  - a failed undo is no longer marked as undone;
  - your own undo or rewind is no longer logged as a student change;
  - one device that fails to read no longer hides the whole lab; a partial read is never treated
    as a change;
  - one damaged line in the history no longer breaks every command; it is skipped and counted;
  - a restore is no longer split in the middle of a block, so the watcher's read can't reset the
    config mode between parts;
  - save points taken in the same second no longer collide;
  - the watcher reconnects if the connection to Packet Tracer drops;
  - a rewind that worked is always recorded;
  - deleting many devices, or two labs made from the same template, no longer confuses which lab
    is which;
  - devices with the same name no longer flood the history;
  - only commands that were accepted are named as the cause of a change, looked for across more
    than one check;
  - a pure reorder of lines is no longer reported as "VLAN table changed";
  - rewinding to a point you had already rewound past now shows the right history;
  - "checked" after a rewind now also checks PCs, servers and cables;
  - The preview builds could overwrite a newer file it didn't understand; file formats now use separate ids;
  - `status` no longer crashes on an error reply from Packet Tracer;
  - a save point name longer than 64 characters gets a message instead of a crash;
  - Windows: reading the store while another process writes it no longer fails.

### Security

- Redaction fails closed. A line that looks like it holds a secret is hidden even when its exact
  form isn't known (the preview builds missed `key` with no indent, `ip ftp password` and `enable algorithm-type`).
  The cost is that a harmless number, such as `tunnel key 5`, may show as hidden.
- Every line of device output in the CLI log is checked for secrets, not only lines after a
  recognised prompt.
- FTP and email passwords, NTP keys and HTTP credentials are treated as secrets like IOS secrets:
  they are kept only inside snapshot files, never in history, logs, JSON output, MCP replies or error
  messages.
- Calls to Packet Tracer on your own computer ignore proxy settings (`HTTP_PROXY` and similar).
- Windows: the store's privacy setting is saved, so it isn't redone or lost.

### Known limitations

- Undoing a canvas change touches only its own cable, note, device or description and checks that
  item, not the whole device.
- Two copies of the same template lab share one history (the devices have the same serial numbers).
  `rewind` refuses a save point taken from the other file.
- Leaving VTP transparent mode can't be undone precisely (a config without vtp lines doesn't say server or client); use `rewind`.
- Packet Tracer has no way for a program to do these, so they can only be fixed with `rewind`, and
  ciscopktrewind says so up front: a deleted device, creating or deleting a web page, removing an
  email account that was added, AAA client lists, desktop firewall rules, IoT and wireless security.
