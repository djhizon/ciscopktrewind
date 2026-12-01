# SYNTHETIC 3560 captures (package H): replace with real ones

**Nothing in this folder was read from a device.** The corpus rule ("never hand-edit a capture") is broken
here on purpose, until the lead replaces these files with real captures.

`mls1-3560.full.running-config.txt` was built by hand from the real PT 9.0.0 capture
`corpus/pt-9.0.0/mls1-3560.l3.running-config.txt`, keeping its exact formatting, and adds features that
capture lacks: an access port, a shut access port with a description, trunk native/allowed VLANs on a
member and on an L2 `Port-channel1`, a second member (Fa0/5), an L3 `Port-channel2` with a routed member
(Fa0/6, `channel-group 2 mode on`), a shut SVI (`Vlan20`, invented MAC), a second OSPF network, a static
default route and a second spanning-tree priority. `mls1-3560.full.meta.json` has an invented VLAN table.

Guesses to check against the real capture (line order inside an interface, whether a trunk member prints
the Port-channel's trunk lines, what an L3 Port-channel prints) are listed in package H's report.

To replace: type the commands that produce this state on a real PT 3560-24PS, capture
`show running-config` and the `VlanManager` table, and overwrite both files (then delete this README's
"SYNTHETIC" warning, or move them into `corpus/pt-9.0.0/`). The goldens in
`tests/golden/test_h_multilayer_plans.py` that use this file will need their expected lists rechecked.
No secrets are in this folder.
