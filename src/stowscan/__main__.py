"""Lets `python -m stowscan` work. Prefer the `stowscan` command."""

import os
import sys

# `python -m` puts the current folder first on the import path, so a scanned project
# holding a file called json.py would have it executed. Drop that entry.
if sys.path and not sys.flags.safe_path and os.path.abspath(sys.path[0] or ".") == os.getcwd():
    del sys.path[0]

from stowscan.cli import main  # noqa: E402

sys.exit(main())
