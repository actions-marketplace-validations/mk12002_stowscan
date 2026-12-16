# Benchmarks

Offline, standard-library scripts that print what the current build does.

| Script | Axis | What it does |
|---|---|---|
| [`run_performance.py`](run_performance.py) | **Speed** | Times representative workloads (bundled sample/fixtures + synthetic large manifests). |
| [`run_accuracy.py`](run_accuracy.py) | **False alarms on names** | Runs the typosquat matcher on 12,000 popular names it has never seen (`data/`), and on mutated names. |
| [`run_calibration.py`](run_calibration.py) | **False alarms on projects** | Scans real projects you point it at and lists findings. |

## Performance

```sh
python benchmarks/run_performance.py
```

Prints a table for a typical project, the npm fixture, a large lockfile, and a
large manifest, plus the corpus size and the environment. Interpretation and the
reference numbers are in
[docs/benchmarks/performance.md](../docs/benchmarks/performance.md).

## Calibration (false positives)

```sh
# Check out some real, clean projects first, then:
python benchmarks/run_calibration.py path/to/flask path/to/express path/to/ripgrep
# or:
python benchmarks/run_calibration.py --root ./calibration-corpus
```

This measures the **false-positive axis only** — it does not prove detection.
True positives are proven by the inert fixture suite
([`tests/test_ecosystems.py`](../tests/test_ecosystems.py)), which asserts exact
rule firings on benign mimics of each attack class. The published results and their
limits are in [docs/CALIBRATION.md](../docs/CALIBRATION.md).

> **Why not vendor the real projects here?** Checking third-party project trees
> into this repo would bloat it and entangle their licenses. The harness scans
> whatever you point it at, so the measurement stays reproducible without
> vendoring. This is also why the numbers you get are genuinely *yours*, run on
> *your* checkout — not a screenshot to trust.
