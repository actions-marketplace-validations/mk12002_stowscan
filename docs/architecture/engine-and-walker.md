# Engine & walker

The engine (`core/engine.py`) orchestrates the one pass and owns file discovery.
Because the scanned tree is **untrusted input**, discovery is where the first
line of hardening lives.

## `scan()` — the orchestrator

```python
def scan(root, corpus, ecosystems=None, generated_at=None, *, intel=None,
         exclude=(), respect_gitignore=False, scan_installed=True,
         ignore_rules=()) -> Report
```

1. Build an empty `Report` with the tool version and one `generated_at` timestamp,
   **the only source of nondeterminism**. Pin it, as the tests do, and every report is
   byte-reproducible.
2. `discover(root)` walks the tree and returns the files worth reading, the folders of
   installed packages, and any gaps.
3. `collect()` runs each ecosystem's parser and yields a `ScanContext`.
4. Run every rule on each context. R6 also receives the malware feeds (`intel`).
5. Add the gaps: unsupported ecosystems, scripts that could not be read, limits hit.
6. `apply_risk_model(report)`, then `report.finalize()` for a stable sort.

`stowaway diff` (`diff.py`) reuses `discover`, `collect` and `scan` on two versions of
a project and compares the results.

Progress goes to the standard `logging` module. The library never configures a
handler, so `import stowaway` stays silent.

## The walker

| Limit | How | Why |
|---|---|---|
| **No links followed** | Symlinks and Windows junctions are skipped | A link cannot lead the walk out of the project. |
| **Installed and generated folders set aside** | `DEFAULT_EXCLUDED_DIRS` | Their own manifests are noise. `node_modules` and virtual environments are read separately, and only for code that runs by itself. |
| **Hidden folders skipped** | except those in `_REPO_DIRS`, such as `.github`, `.vscode` and `.claude` | Those hold files that act on their own. |
| **File count** | `MAX_FILES_WALKED = 200_000` | A huge tree stops the walk and is reported as a gap. |

Only names on an allow list are returned. Everything else is skipped without being
opened.

**The project's `.gitignore` is ignored by default.** It is untrusted, and one line in
it would hide a payload. `--respect-gitignore` opts in, with a limit on its size and a
simple subset of the syntax (no negation, no anchoring).

## Coverage

`Report.coverage` is `complete`, `partial` or `none`, and `Report.gaps` says what was
not read. Every report shows the gaps. With `none`, no score is shown.

## Where the confinement guarantee is enforced

The walker finds files; the **parsers read them** — and every read goes through
`read_text_capped` / `resolve_within_root` in `ecosystems/base.py`, which confine
every read to the scan root and cap its size. That is the arbitrary-file-read
guard, covered in **[Parsers](parsers.md)** and the
[threat model](../THREAT_MODEL.md).

---

Next: **[Parsers](parsers.md)** — turning many formats into one clean
context.
