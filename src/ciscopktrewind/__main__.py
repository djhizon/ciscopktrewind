"""`python -m ciscopktrewind`: the same command line, when the script isn't on PATH."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
