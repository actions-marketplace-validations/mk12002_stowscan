"""The Python side of the browser demo: a manifest or lockfile in, Stowscan's own HTML report out.

``worker.js`` runs this inside Pyodide, using the released package from PyPI.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.emitters import html_emitter

MAX_INPUT_BYTES = 2_000_000


def _message(text: str) -> str:
    return json.dumps({"message": text})


def scan_text(text: str, kind: str = "package.json") -> str:
    """Scan ``text`` as a file called ``kind``. Return JSON with ``html``, a ``message``, or both."""
    if not text.strip():
        return _message("Paste a file first, or load an example.")
    data = text.encode("utf-8", "replace")
    if len(data) > MAX_INPUT_BYTES:
        return _message("That is over 2 MB. Run Stowscan locally for input this large.")

    previous = Path.cwd()
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary).resolve()
        # ``kind`` comes from the page's fixed list; keep only a plain file name anyway.
        (folder / Path(kind).name).write_bytes(data)
        # The report names the folder it scanned, so scan "." rather than a temporary path.
        os.chdir(folder)
        try:
            report = scan(".", load_corpus())
        finally:
            os.chdir(previous)
    answer = {"html": html_emitter.emit(report)}
    if report.warnings:
        answer["message"] = "Part of this input could not be checked. See the report for details."
    return json.dumps(answer)
