"""Exit codes, the same for the text CLI, `--json` and the MCP server (0.3 contract).

Stable: scripts and AI agents branch on these. Add new codes at the end; never reuse one.
"""

OK = 0               # done (and checked, where checking applies)
FAILED = 1           # tried, and it didn't work or couldn't be checked
USAGE = 2            # bad command line (argparse also uses 2)
NOTHING = 3          # nothing to undo / redo / rewind to
UNREACHABLE = 4      # Packet Tracer not running, extension not connected, or not answering
REFUSED = 5          # refused on purpose: unsafe, stale, wrong lab, or a rewind-only change
NEEDS_CONFIRM = 6    # would change the lab: re-run with --yes (or pass the plan id it printed)
BUSY = 7             # another ciscopktrewind is changing this lab right now (operation lock)

NAMES = {OK: "ok", FAILED: "failed", USAGE: "usage", NOTHING: "nothing", UNREACHABLE: "unreachable",
         REFUSED: "refused", NEEDS_CONFIRM: "needs_confirm", BUSY: "busy"}
