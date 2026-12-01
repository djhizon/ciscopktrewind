# Corpus

Configs captured from real devices, used as golden test fixtures. Never hand-edit a capture: if one needs to change, capture it again.

## pt-9.0.0/

Cisco Packet Tracer 9.0.0 on macOS, read with `device.enterCommand("show running-config", "enable")` through Mats2208's bridge on 2026-12-01.

| File | What it covers |
|---|---|
| `r1-2911.running-config.txt` | Router: DHCP pool, ACL 101 applied inbound, OSPF, a two-line banner, a description with a comma, `password 7` on vty, PT's default lines |
| `sw1-2960-24tt.running-config.txt` | Switch: access ports in VLANs 10/20. On PT's 2960, VLANs are **not** in running-config |
| `*.meta.json` | Device identity and the `VlanManager` table at capture time |

**Secrets:** the only one is `password 7 0822455D0A16` in R1's vty, which is the lab test password `cisco` (type 7 is reversible). Serial numbers are PT-generated. No real credentials may ever be added here.
