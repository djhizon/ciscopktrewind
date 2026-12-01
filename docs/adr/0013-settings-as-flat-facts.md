# 0013. PC, server and service settings are flat facts with one schema

Status: accepted (2026-12-01)

## Context

0.3 adds undo for PCs, laptops and servers, not just routers and switches. These devices have no running-config. Their settings live behind many separate Packet Tracer calls: the IP on the port, the gateway on `HostIpProcess`, the DNS server on `DnsClientProcess` (spike S8; the port's own DNS getter returns null), and each server service on its own process.

Spike S9 measured 34 settings on PT 9.0.0. All 34 could be changed, read back and restored exactly. So the values can be read and written precisely; the question was how to store and compare them.

## Decision

A device's settings are a flat list of facts: a key and a value, like `host.gateway` or `svc.dns.a.lab.test`. One table, `SCHEMA` in `facts.py`, lists every key we read. For each key it says its plain name, whether it is a secret, whether it changes on its own (then it is never reported as a change), the order its setters must run in, and whether undo can put it back.

The diff, the description shown to the student, the undo plan and the check after undo all come from that one table. The Packet Tracer code in `transports/pt_js.py` must read and write exactly those keys. Snapshots with facts are saved in a new format 2; a format-2 id never equals a format-1 id, so 0.1 and 0.2 stores load and behave the same.

## Consequences

Adding a setting means one schema row plus its getter and setter. A setting that isn't in the schema is never read, so it can't cause a false change.

Proof on real PT (engine proof): two reads of an unchanged lab showed no phantom changes; a full read of a 4-device lab took 33 ms; 22 of 22 PC and server settings changes were undone and read back exactly.

Secrets such as FTP passwords, email passwords and the NTP md5 key are marked in the schema. They are kept raw only inside snapshot files, as in ADR 0006.
