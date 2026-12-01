# 0014. Every change to the lab is one guarded operation that is never sent twice

Status: accepted (2026-12-01)

## Context

In 0.2, Packet Tracer sometimes stopped answering for 30 to 60 seconds and then ran the waiting request late (seen in 3 of 5 proof runs). Spike S13b found why some replies never came: two requests run in one batch reported under the wrong id. With two clients, 10 of 80 requests got no answer and 6 of 80 got the other client's reply.

That is dangerous for changes. If a change has no reply, sending it again may run it twice. If it runs late, the lab may have changed in between. And a check made in one call and a change made in the next call leave a gap where the student can type.

## Decision

Every change ciscopktrewind makes to a device or to the canvas goes through the same guarded call (an `Op` in `ops.py`, or the same guard for typed IOS chunks). Opening a rewind copy is separate: a save point of the current lab is always taken first, and the fingerprint is checked.

- **One call.** An Op checks its guard, applies the change and reads it back, all inside one Packet Tracer call. Nothing can happen between the check and the change.
- **A guard.** The Op says what must still be true: the device's serial, the current config hash, a port that must be free, a name that must be free, and so on. If anything differs, the Op does nothing and reports `refused-stale`.
- **An expiry.** Each Op carries a deadline (20 seconds by default). If Packet Tracer gets it later, it does nothing and reports `expired`.
- **An op-id ledger.** Packet Tracer remembers the ids of the Ops it ran (the last 256). A second delivery of the same Op returns the first result instead of running again.
- **Never re-send.** An Op with no reply has the outcome `unknown`. The caller reads the lab again and decides from what it sees.

## Consequences

A late, lost or duplicated request can't change the lab twice or change a lab that moved on. The cost is that a slow Packet Tracer gives an "unknown" result that needs a fresh read, never a quick retry.

A 180-second soak with 31 devices and a second client reading the lab at the same time recorded no duplicate changes, no lost or misdelivered replies, and no student change labelled as our own (7 of 7 checks).
