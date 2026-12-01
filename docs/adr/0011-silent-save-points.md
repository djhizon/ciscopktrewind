# 0011. Silent save points through fileSaveToBytes

Status: accepted (2026-12-01)

## Context

`rewind` needs whole-lab save points taken in the background. Spike S12 on Packet Tracer 9.0.0: `fileSaveAsNoPrompt(path)` saves the lab but **switches the active file** to `path`, so the student's next Ctrl+S would write into our store. `fileSaveToBytes()` returns the whole lab and leaves the active file alone. `fileOpen(copy)` reopens a lab in 0.7-1.5 s; it **discards unsaved changes without asking**; the .pkt keeps running-configs; serial numbers survive. `fileOpenFromBytes` rejected every argument shape tried.

## Decision

Save points are `fileSaveToBytes()` bytes (read in 150 KB slices to stay under the bridge's 1 MiB reply limit) written by ciscopktrewind into the private store, with a manifest (sha256, reason, label, the lab file, device keys, each device's snapshot and facts ids, and the topology id). A rewind always takes a save point of the current lab first, refuses a file that doesn't match its fingerprint, writes a **copy** next to the student's file and opens that, then checks every device's config or settings and the canvas against the manifest. `fileSaveAs*` is never used.

## Consequences

The student's file is never retargeted or overwritten. Rewinding leaves the student on a copy named "(rewound to HH-MM)". Proof: `proof/results/2026-12-01-v0.1.md`.
