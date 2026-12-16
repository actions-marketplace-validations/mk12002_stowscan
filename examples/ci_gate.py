#!/usr/bin/env python3
"""Use Stowscan as a CI merge gate from Python.

Mirrors what `stowscan scan . --fail-on P0` does in a pipeline: scan, and exit
non-zero if any package is assessed at or above a chosen priority threshold, so
a bad dependency blocks the merge. Writes a SARIF report alongside for
code-scanning upload.

    python examples/ci_gate.py           # exits 1 on the sample (has a P0)
    echo $?                              # -> 1

Exit codes match the CLI: 0 clean/below-threshold, 1 gate tripped.
"""

from __future__ import annotations

import sys
from pathlib import Path

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.core.models import Priority
from stowscan.emitters import sarif_emitter

SAMPLE = Path(__file__).parent / "sample_project"
THRESHOLD = Priority.P0  # block only the most urgent; raise to P1/P2 to tighten


def main() -> int:
    report = scan(SAMPLE, load_corpus(internal_prefixes=("@acme/",)))

    # Emit SARIF for GitHub code scanning (github/codeql-action/upload-sarif).
    out = Path("stowscan-report.sarif")
    out.write_text(sarif_emitter.emit(report), encoding="utf-8", newline="\n")

    gated = report.findings_at_or_above(THRESHOLD)
    counts = report.priority_counts()
    print(
        f"score {report.project_score}/100 | "
        f"P0:{counts['P0']} P1:{counts['P1']} P2:{counts['P2']} P3:{counts['P3']} "
        f"| wrote {out}"
    )
    if gated:
        print(f"FAIL: {gated} package(s) at or above {THRESHOLD.name}", file=sys.stderr)
        return 1
    print("PASS: no findings at or above the gate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
