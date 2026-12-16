# Examples

Runnable, self-contained examples of using Stowscan — both as a **CLI** and as a
**Python library**. Every script scans [`sample_project/`](sample_project/), an
**inert** sample that declares a typosquat (`expresz`, one edit from `express`)
and an internal-namespace package (`@acme/telemetry`). It contains **no
executable code** — the findings are purely name-based.

First install the package (from the repo root):

```sh
pip install -e .
```

## Python library

| Script | Shows |
|---|---|
| [`python_api.py`](python_api.py) | Scan a directory and inspect the `Report` / `Finding` objects |
| [`ci_gate.py`](ci_gate.py) | Fail the build when a package is assessed at or above a priority (exit codes) |
| [`baseline_workflow.py`](baseline_workflow.py) | Accept reviewed findings with a fingerprint-keyed baseline (VEX-lite) |
| [`emit_reports.py`](emit_reports.py) | Produce JSON, self-contained HTML, and SARIF 2.1.0 programmatically |

```sh
python examples/python_api.py
python examples/ci_gate.py            # exits 1 — the sample has a P0
python examples/baseline_workflow.py
python examples/emit_reports.py ./out
```

## CLI, on the same sample

```sh
# Readable report in the terminal
stowscan scan examples/sample_project --internal-prefix @acme/

# All formats, CI gate on P0 (exits 1 on this sample)
stowscan scan examples/sample_project --internal-prefix @acme/ \
    --format all --out ./out --fail-on P0

# What a rule means and when it is wrong
stowscan explain R1

# Judge names before installing them (exits 1)
stowscan check npm express expresz
```

[`stowscan.toml`](stowscan.toml) is a commented settings file to copy from.

Expected on the sample: **R1** typosquat on `expresz` and **R2** dependency
confusion on `@acme/telemetry` — score 45/100, one P0 and one P1.

Everything is offline (no network at scan time), static (scanned code is never
executed), and deterministic (same input → byte-identical output apart from the
single report timestamp).
