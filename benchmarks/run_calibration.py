#!/usr/bin/env python3
"""Reproducible false-positive (calibration) harness for Stowscan.

Scans one or more *real, clean* project directories and reports how many findings
Stowscan raises. A clean project should score 100/100 with zero findings; any
finding on a genuinely clean project is a false positive to investigate.

    # Scan projects you've checked out locally:
    python benchmarks/run_calibration.py path/to/flask path/to/express ...

    # Or point at a directory of checked-out projects:
    python benchmarks/run_calibration.py --root ./calibration-corpus

This measures the false-positive axis only — it does NOT prove detection. True
positives are proven by the inert fixture suite (tests/test_ecosystems.py). See
docs/CALIBRATION.md for the published results and the exact projects used.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan


def _scan_one(path: Path) -> tuple[int, int, int]:
    """Return (score, findings, declared-dep count) for one project."""
    report = scan(path, load_corpus(), generated_at="X")
    declared = 0
    # Count declared deps across ecosystems for context (re-parse cheaply).
    from stowscan.ecosystems import ALL_ECOSYSTEMS

    files = [p for p in path.rglob("*") if p.is_file()]
    for eco_cls in ALL_ECOSYSTEMS.values():
        try:
            declared += len(eco_cls().scan(path, files).declared)
        except Exception:  # noqa: BLE001 - harness is best-effort per project
            pass
    return report.project_score, len(report.findings), declared


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("projects", nargs="*", help="project directories to scan")
    ap.add_argument("--root", help="directory whose immediate subdirs are projects")
    args = ap.parse_args(argv)

    targets: list[Path] = [Path(p) for p in args.projects]
    if args.root:
        targets += [p for p in Path(args.root).iterdir() if p.is_dir()]
    targets = [p for p in targets if p.is_dir()]
    if not targets:
        print("no project directories given; see --help", file=sys.stderr)
        return 2

    total_deps = 0
    total_fps = 0
    clean = 0
    print(f"\n{'project':<30} {'score':>6} {'findings':>9} {'declared':>9}")
    print("-" * 58)
    for path in sorted(targets):
        score, findings, declared = _scan_one(path)
        total_deps += declared
        total_fps += findings
        clean += 1 if findings == 0 else 0
        flag = "" if findings == 0 else "  <-- investigate"
        print(f"{path.name:<30} {score:>6} {findings:>9} {declared:>9}{flag}")
    print("-" * 58)
    print(
        f"{len(targets)} projects | {clean} scored 100/100 | "
        f"{total_fps} findings across {total_deps} declared dependencies\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
