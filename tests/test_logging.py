"""Logging is a library-vs-application boundary contract.

The library modules must only *emit* records (via `logging.getLogger(__name__)`)
and never configure handlers — that is the CLI's job. These tests pin that
invariant so a future refactor can't make `import stowscan` start writing to a
console, and confirm the CLI's `-v/-vv/--quiet` verbosity mapping.
"""

from __future__ import annotations

import logging
import subprocess
import sys

from stowscan.cli import _configure_logging


def test_library_import_installs_no_handlers():
    # A library must not configure logging; importing it stays silent unless the
    # application opts in. Checked in a *fresh* interpreter because pytest shares
    # one process — a CLI test running scan() legitimately installs a handler,
    # so the invariant is only meaningful at import time in a clean process.
    code = (
        "import logging, stowscan, stowscan.core.engine, stowscan.ecosystems.base;"
        "lg = logging.getLogger('stowscan');"
        "assert lg.handlers == [], lg.handlers;"
        "print('ok')"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_configure_logging_verbosity_levels():
    root = logging.getLogger("stowscan")
    try:
        _configure_logging(verbose=0, quiet=False)
        assert root.level == logging.WARNING
        _configure_logging(verbose=1, quiet=False)
        assert root.level == logging.INFO
        _configure_logging(verbose=2, quiet=False)
        assert root.level == logging.DEBUG
        _configure_logging(verbose=2, quiet=True)  # --quiet wins over -vv
        assert root.level == logging.ERROR
    finally:
        # Leave the global logger as we found it for other tests.
        _reset_stowscan_logger(root)


def test_configure_logging_is_idempotent():
    root = logging.getLogger("stowscan")
    try:
        _configure_logging(verbose=1, quiet=False)
        _configure_logging(verbose=1, quiet=False)
        console_handlers = [
            h for h in root.handlers if getattr(h, "_stowscan_console", False)
        ]
        assert len(console_handlers) == 1  # handlers must not stack
    finally:
        _reset_stowscan_logger(root)


def _reset_stowscan_logger(root: logging.Logger) -> None:
    for h in list(root.handlers):
        if getattr(h, "_stowscan_console", False):
            root.removeHandler(h)
    root.setLevel(logging.NOTSET)
