# Architecture decision records

Short records of the decisions that shape ciscopktrewind, each with the evidence behind it. Spike numbers refer to `HANDOFF.md` and `spikes/`.

- [0001. Own diff engine; hier_config only as a reference](0001-own-diff-engine.md)
- [0002. Restore targets are device captures, never hand-written text](0002-targets-are-device-captures.md)
- [0003. Order-sensitive lists are rebuilt, not patched](0003-ordered-lists-rebuild.md)
- [0004. Apply by structure on PT, never send `end`](0004-structured-apply-on-pt.md)
- [0005. Verification reports exact and semantic match separately](0005-verify-exact-and-semantic.md)
- [0006. Secrets stored raw, redacted everywhere else](0006-secrets-raw-redacted-on-display.md)
- [0007. PT access is injected; packet-tracer-mcp is an optional extra](0007-transport-injection.md)
- [0008. No IOS simulator in CI](0008-no-simulator-in-ci.md)
- [0009. The watcher polls; it doesn't hook](0009-watcher-polls.md)
- [0010. No `write memory` by default](0010-no-write-memory.md)
- [0011. Silent save points through fileSaveToBytes](0011-silent-save-points.md)
- [0012. Two verbs: undo one change, rewind the whole lab](0012-undo-and-rewind.md)
