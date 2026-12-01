# How AI was used

ciscopktrewind was built with AI assistance, and this file says how, plainly. The point of the project is a tool you can trust, so the way it was made should be checkable too.

## Who did what

- **The author** chose the problem (students losing working Packet Tracer configs), set the scope and the quality bar, made the product and design decisions recorded in [`docs/adr/`](docs/adr/) and [`HANDOFF.md`](HANDOFF.md) (own diff engine, live watcher in v1, optional Packet Tracer extra, keeping upstream fixes local), ran the Packet Tracer lab, and directed the logo.
- **Claude** (Anthropic), working in Claude Code, wrote most of the code, tests, scripts and documentation under that direction, and ran the experiments against Packet Tracer through its scripting API.
- **A separate Claude reviewer** wrote the first architecture and security plan ([`docs/architecture-plan.md`](docs/architecture-plan.md)) and later reviewed the snapshot store and redaction for security problems.

## How the output was checked

AI-written code is only as good as the checks around it, so:

- **Measured, not assumed.** Every IOS behaviour the code depends on was first tested on a real device; the experiments are kept in [`spikes/`](spikes/), including the ones that were wrong.
- **Tests first** for the planner, store and restore flow, built from real failures (test 1's 12 student mistakes, the review's 11 findings).
- **A deliberately broken parser** was used to check that the golden tests actually catch mistakes.
- **Review findings were reproduced before being fixed**, because the reviewer couldn't run code and some claims had to be confirmed.
- **The pass rate comes only from real Packet Tracer runs** ([`proof/`](proof/)), with version, seed and every failure in the report.

## What went wrong along the way

Kept on purpose, because they show what the checks are for:

- An early result of "9/9 restored" was false (the mistakes had never applied). Caught by reading the device's actual state, not the summary.
- The first redaction and store code had 11 security problems, found by the review.
- One restore path would have deleted every VLAN on a switch; a test caught it before it ran on a device.
