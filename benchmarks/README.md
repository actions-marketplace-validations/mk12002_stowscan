# Benchmarks

Offline, standard-library scripts that print what the current build does.

| Script | Axis | What it does |
|---|---|---|
| [`run_performance.py`](run_performance.py) | **Speed** | Times representative workloads (bundled sample/fixtures + synthetic large manifests). |
| [`run_accuracy.py`](run_accuracy.py) | **False alarms on names** | Runs the typosquat matcher on 12,000 popular names it has never seen (`data/`), and on mutated names. |
| [`run_calibration.py`](run_calibration.py) | **False alarms on projects** | Scans real projects you point it at and lists findings. |
| [`fetch_samples.py`](fetch_samples.py), [`run_detection.py`](run_detection.py) | **Real malware** | Downloads real malicious and clean packages, then scans them in a container without a network. |
| [`run_updates.py`](run_updates.py) | **Hijacked updates** | Compares hijacked releases, and ordinary updates of popular packages, with the release before. Needs a network and reads the samples in memory only. |
| [`show_sample.py`](show_sample.py) | **Real malware** | Runs the command line on one of those samples. |

Results per package are in [`results/`](results/). The method, the numbers and the exact
commands are in [docs/EVIDENCE.md](../docs/EVIDENCE.md). **The samples are live malware:
use the containers shown there.**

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

This measures the **false-positive axis only**. The published results and their
limits are in [docs/CALIBRATION.md](../docs/CALIBRATION.md).

> **Why not vendor the real projects here?** Checking third-party project trees
> into this repo would bloat it and entangle their licenses. The harness scans
> whatever you point it at, so the measurement stays reproducible without
> vendoring. This is also why the numbers you get are genuinely *yours*, run on
> *your* checkout — not a screenshot to trust.
