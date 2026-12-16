#!/usr/bin/env python3
"""Reproducible performance harness for Stowscan.

Times a few representative workloads and prints a table. All inputs are either
the bundled fixtures/sample or synthetic manifests built in a temp directory —
nothing here needs the network. Numbers vary with hardware and Python version;
the *shape* (declared-dependency count dominates cost, via R1) is stable.

    python benchmarks/run_performance.py

See docs/benchmarks/performance.md for the interpretation.
"""

from __future__ import annotations

import json
import platform
import tempfile
import time
from pathlib import Path

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan

REPO = Path(__file__).resolve().parent.parent


def _time(fn, repeat: int) -> float:
    """Mean wall-clock milliseconds over `repeat` runs."""
    start = time.perf_counter()
    for _ in range(repeat):
        fn()
    return (time.perf_counter() - start) / repeat * 1000


def _make_npm_project(declared: int, locked: int) -> Path:
    d = Path(tempfile.mkdtemp())
    (d / "package.json").write_text(
        json.dumps(
            {
                "name": "big",
                "version": "1.0.0",
                "dependencies": {f"pkg-{i}": "^1.0.0" for i in range(declared)},
            }
        ),
        encoding="utf-8",
    )
    lock = {"name": "big", "lockfileVersion": 3, "packages": {"": {"name": "big"}}}
    for i in range(locked):
        lock["packages"][f"node_modules/pkg-{i}"] = {
            "version": "1.0.0",
            "resolved": f"https://registry.npmjs.org/pkg-{i}/-/pkg-{i}-1.0.0.tgz",
            "integrity": "sha512-" + "A" * 64,
        }
    (d / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return d


def main() -> None:
    corpus = load_corpus(internal_prefixes=("@acme/",))
    # Warm the corpus (first load parses the bundled name lists).
    scan(REPO / "examples" / "sample_project", corpus, generated_at="X")

    rows: list[tuple[str, str]] = []

    rows.append(
        (
            "Typical project (sample_project, ~5 declared)",
            f"{_time(lambda: scan(REPO / 'examples' / 'sample_project', corpus, generated_at='X'), 50):.1f} ms",
        )
    )
    npm_fx = REPO / "tests" / "fixtures" / "npm-project"
    npm_corpus = load_corpus(internal_prefixes=("mycorp-",))
    rows.append(
        (
            "npm fixture (manifest + lock + hook)",
            f"{_time(lambda: scan(npm_fx, npm_corpus, generated_at='X'), 50):.1f} ms",
        )
    )
    big_lock = _make_npm_project(declared=20, locked=5000)
    rows.append(
        (
            "Large lockfile (5,000 locked, ~20 declared)",
            f"{_time(lambda: scan(big_lock, corpus, generated_at='X'), 3):.0f} ms",
        )
    )
    big_manifest = _make_npm_project(declared=1000, locked=1000)
    rows.append(
        (
            "Large manifest (1,000 declared)",
            f"{_time(lambda: scan(big_manifest, corpus, generated_at='X'), 3):.0f} ms",
        )
    )

    corpus_size = sum(len(corpus.names(e)) for e in ("npm", "pypi", "go", "cargo"))

    print(f"\nStowscan performance — Python {platform.python_version()} "
          f"on {platform.system()} ({platform.machine()})\n")
    width = max(len(r[0]) for r in rows)
    for label, value in rows:
        print(f"  {label:<{width}}  {value:>10}")
    print(f"\n  Bundled corpus: {corpus_size} names across 4 ecosystems\n")


if __name__ == "__main__":
    main()
