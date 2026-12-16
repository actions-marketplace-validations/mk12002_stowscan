#!/usr/bin/env python3
"""Accept reviewed findings with a baseline (VEX-lite), from Python.

A baseline lets a team acknowledge specific, reviewed findings — each with a
written reason — so CI stays intentionally green for *accepted* risk without
lowering the gate for *new* findings. Suppression is keyed on each finding's
stable `fingerprint` (rule + ecosystem + package + file + reviewed content), so
moving a line or rewording a message does not un-suppress it, but a change to
the install script you reviewed does.

    python examples/baseline_workflow.py

The baseline is written to a temp file; nothing in the repo is modified.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from stowscan.core.baseline import apply_baseline, load_baseline, serialize_baseline
from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan

SAMPLE = Path(__file__).parent / "sample_project"


def main() -> None:
    corpus = load_corpus(internal_prefixes=("@acme/",))

    # 1. First scan: some findings. This is what a fresh pipeline sees.
    first = scan(SAMPLE, corpus)
    print(f"first scan:  {len(first.findings)} finding(s), score {first.project_score}")

    # 2. A reviewer accepts them: write a baseline suppressing all current
    #    findings. In practice you then edit the placeholder `reason` fields.
    with tempfile.TemporaryDirectory() as td:
        baseline_path = Path(td) / ".stowscan-baseline.json"
        baseline_path.write_text(serialize_baseline(first), encoding="utf-8", newline="\n")
        print(f"wrote baseline -> {baseline_path.name}")

        # 3. Next scan: apply the baseline. Accepted findings drop out; the risk
        #    model re-runs so the score reflects only what remains.
        second = scan(SAMPLE, corpus)
        suppressed = apply_baseline(second, load_baseline(baseline_path))
        print(
            f"second scan: {len(second.findings)} finding(s) after baseline "
            f"({suppressed} suppressed), score {second.project_score}"
        )

    # A broken or missing baseline fails OPEN — it can never hide a new finding.


if __name__ == "__main__":
    main()
