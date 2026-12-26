# Contributing to Stowscan

Thanks for helping harden the software supply chain. Please read the one hard
rule first.

## The inert-fixture law (non-negotiable)

**Stowscan detects malware. The repository must never contain functional
malware — not as an example, not commented out, not anywhere.**

Every test fixture is a **benign mimic**: a file that structurally resembles
an attack pattern but does nothing harmful. Concretely:

- A "network call" is `console.log("simulated-network-call ...")` or a
  `println!("cargo:warning=simulated...")` — never a real request.
- A "credential read" is a credential path *inside a string that is printed* —
  never an `open()`/`readFile` of a real path.
- An "obfuscated payload" is a base64 literal that decodes to
  `HARMLESS FIXTURE ...` — never eval'd or exec'd.
- Fixture package names are obviously synthetic (`example-fixture-pkg`,
  `expresz`). **Never name a real package as malicious**, anywhere.

This is enforced automatically. `tests/test_inertness_guard.py` scans every
fixture and fails the build if it finds functional network code, functional
credential reads, eval/exec of decoded content, or a base64 blob that decodes
to anything other than the harmless marker. If you add a fixture, the guard
must still pass. Do not weaken the guard to accommodate a fixture — fix the
fixture.

Also: **no fabricated threat intelligence.** Do not invent CVE numbers,
incident names, statistics, or vendor attributions. Detection rules encode
*pattern knowledge* (obfuscation shapes, suspicious API combinations), which is
legitimate; invented specifics are not.

## Development setup

```sh
pip install -e ".[dev]"
pytest            # all fixtures inert
ruff check .      # lint
mypy              # type-check (targets src/stowscan via pyproject)
```

Where the moving parts live:

- **Name-matching machinery** (edit distance, keyboard/homoglyph tables, and
  the structural transformations — affix augmentation, token reordering,
  pluralization, delimiter folding) is in `src/stowscan/core/corpus.py`; R1 in
  `src/stowscan/rules/typosquat.py` consumes it.
- **Behavioral patterns** (B1–B6, B8) and the decoded-payload magic-byte inspector
  are in `src/stowscan/rules/behavior.py`; the B7 combination escalation lives in
  `src/stowscan/core/risk.py`.
- **Baseline suppression** is `src/stowscan/core/baseline.py`. It matches a finding's
  `fingerprint()`, which covers the reviewed content. SARIF uses `identity()`, which
  does not. Both are in `src/stowscan/core/models.py`.
- **Files that act on their own** are collected in `src/stowscan/ecosystems/repo_eco.py`
  and judged in `src/stowscan/rules/repo.py`.
- **Bundled data** is built by `tools/build_data.py`, which uses the network. Only
  `src/stowscan/update.py` and `ai.py` may import networking inside the package; a test checks. `fetch.py` uses the first.

## Adding an ecosystem

Implement the `Ecosystem` ABC in `src/stowscan/ecosystems/base.py`:

1. Create `src/stowscan/ecosystems/<name>_eco.py` with a class subclassing
   `Ecosystem`. Implement `discover`, `parse_manifest`, `parse_lockfile`,
   `iter_install_scripts`, and (if it has lockfiles) `discover_lockfiles`.
   Emit `PackageRef`, `LockedPackage`, and `InstallScript` objects onto the
   `ScanContext`. Parse defensively — use `read_text_capped`, catch parse
   errors **including `RecursionError`** and append a `malformed_finding` (LOW)
   rather than raising.

   > **Security rule (non-negotiable):** the input is untrusted. **Always read
   > files through `read_text_capped`** — it confines every read to the scan
   > root, so a manifest can never make Stowscan read a file outside the
   > scanned tree. If your parser follows a path *named inside* a manifest
   > (like npm's `node <file>` indirection), resolve it with
   > `resolve_within_root(candidate, ctx)` and skip it when that returns
   > `None`. Never call `open()` / `read_bytes()` / `.resolve().is_file()`
   > directly on an attacker-influenced path. See `tests/test_security.py`.
2. Register it in `src/stowscan/ecosystems/__init__.py` `ALL_ECOSYSTEMS`.
3. Add a source for popular names to `tools/build_data.py`, which writes
   `src/stowscan/data/popularity/<name>.txt`, most popular first. Credit it in `NOTICE`.
4. Add an **inert** fixture under `tests/fixtures/<name>-project/` covering a
   typosquat, a confusion candidate, ecosystem-appropriate install behavior
   (if the ecosystem has install hooks), and a tampered lockfile.
5. Add a fixture test in `tests/test_ecosystems.py` asserting exact rule
   firings, confidences, and severities.

If the ecosystem has no install-time execution vector (like Go), say so
explicitly in `iter_install_scripts` and document it — an honest scope
statement is better than an over-applied rule.

## Adding a behavioral rule

Behavioral patterns live in `src/stowscan/rules/behavior.py` as `_Pattern`
entries built with `_p(...)`. Each needs:

- a rule id (`R3-Bn` for a new behavior class),
- a regex and the set of languages it applies to,
- a base severity and confidence — **be conservative**; a single signal is
  usually MEDIUM, and CRITICAL is reserved for combinations (see `core/risk.py`
  escalations),
- a `CATALOG` entry with a description **and a false-positive note**. The FP
  note is mandatory: `stowscan rules list` prints it, and calibration is the
  product.

Then add the pattern to the relevant inert fixture so it is exercised, and add
an assertion to the fixture test. After changing any `CATALOG` text, run
`python tools/build_rules_doc.py` to refresh the rule reference.

For name matching, compare `python benchmarks/run_accuracy.py` before and after.

## Calibration is the product

A supply-chain scanner that cries wolf gets uninstalled. Before proposing a
rule that fires at HIGH/CRITICAL, ask: what legitimate package does this? If
the answer is "many", the rule belongs at MEDIUM or LOW, or only as part of a
combination escalation. Prefer corroboration (multiple independent rules on one
package) over turning up the volume on any single heuristic.

## Pull requests

- `ruff check .`, `mypy`, and `pytest` must all pass.
- New detection behavior needs a fixture and a test.
- Keep the runtime dependency list empty unless there is a strong, stated
  justification — Stowscan's own dependency tree is an attack surface.
