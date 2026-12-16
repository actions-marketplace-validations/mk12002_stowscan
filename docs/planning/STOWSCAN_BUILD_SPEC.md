# STOWSCAN — One-Shot Build Specification

*Paste this entire document into Fable 5 as a single build task. Read fully, plan once, build end-to-end in one sustained run. Do not pause for confirmation between components — build the complete system, then report honestly against the acceptance criteria.*

---

## MISSION

Build **Stowscan**, a production-quality, open-source **software supply-chain integrity scanner**. Stowscan statically analyzes a project's dependency manifests, lockfiles, and (optionally) unpacked package sources across **npm, PyPI, Go, and Cargo**, and detects the supply-chain attack patterns that advisory databases miss: typosquatting, dependency confusion, malicious install-time behavior, lockfile tampering, and structural risk signals. It produces scored findings as JSON, self-contained HTML, and SARIF, with a CI merge gate.

Deliverable: a working CLI with a per-ecosystem plugin architecture, a real behavioral rule set, three emitters, a fixture-based test suite, CI configuration, and complete documentation. Fully offline at scan time — no network access required or performed.

---

## NON-NEGOTIABLE CONSTRAINTS

1. **Defensive tool; inert fixtures.** Stowscan detects malicious patterns. The repository must NEVER contain functional malware. All test fixtures are **benign mimics**: files that structurally resemble attack patterns but do nothing harmful (a postinstall that runs `echo simulated-network-call`; a base64 blob that decodes to `"HARMLESS FIXTURE"`). Never generate working exfiltration, downloader, or persistence code — not as an example, not commented out, not anywhere.
2. **No fabricated threat intel.** Do not invent CVE numbers, incident names, statistics, or vendor attributions. Never name a real package as malicious in fixtures or docs — fixture names must be obviously synthetic (`example-fixture-pkg`). Detection rules encode *pattern knowledge* (obfuscation shapes, suspicious API combinations), which is legitimate; invented specifics are not.
3. **Every finding is traceable** to a concrete matched pattern at a real file:line or manifest entry. No vibes-based findings.
4. **Honest confidence.** Every finding carries confidence (HIGH/MEDIUM/LOW). Typosquat distance and behavioral heuristics are probabilistic — mark them honestly and say so in reports. A supply-chain tool that cries wolf gets uninstalled; calibration is a feature, not a disclaimer.
5. **Deterministic and offline.** Same input → byte-identical output (single top-level timestamp excepted). No network calls at scan time; the popularity corpus ships as versioned static data.
6. **Never execute scanned code.** Analysis is purely static — parse, never run. No sandboxing, no dynamic execution, ever.

---

## TARGET STACK

**Python 3.11+**, standard library first, minimal justified dependencies, `pyproject.toml`, console entry point `stowscan`. Engineering standard: a tool you would let scan your own machine.

---

## ARCHITECTURE

```
stowscan/
  core/
    models.py          # Finding, PackageRef, RiskAssessment, Report dataclasses; stable sort keys
    risk.py            # Scoring: rule severities + combination escalation -> priority + project score
    engine.py          # Orchestrates: discover manifests -> ecosystem parsers -> rules -> report
    corpus.py          # Loads bundled popularity corpus + user internal-namespace config
  ecosystems/
    base.py            # Ecosystem ABC: discover(), parse_manifest(), parse_lockfile(), iter_install_scripts()
    npm_eco.py         # package.json, package-lock.json / yarn.lock / pnpm-lock.yaml, install hooks
    pypi_eco.py        # requirements.txt, pyproject.toml, poetry.lock, setup.py static analysis
    go_eco.py          # go.mod, go.sum
    cargo_eco.py       # Cargo.toml, Cargo.lock, build.rs static analysis
  rules/
    typosquat.py       # R1: edit distance + keyboard adjacency + homoglyphs vs corpus
    confusion.py       # R2: internal-namespace shadowing
    behavior.py        # R3: install-script behavioral analysis (B1-B7)
    lockfile.py        # R4: drift, hash integrity, registry URL validation
    structure.py       # R5: offline-derivable structural signals
  emitters/
    json_emitter.py
    html_emitter.py    # self-contained, no CDN
    sarif_emitter.py   # SARIF 2.1.0
  data/
    popularity/        # static top-package name lists per ecosystem (versioned)
  cli.py
tests/
  fixtures/            # inert benign mimics per ecosystem + one clean project
  test_*.py
```

Dependency direction: `ecosystems` and `emitters` depend on `core`; `rules` depend on `core` + `corpus`; `core` depends on nothing internal.

---

## DETECTION RULE SET (the product)

### R1 — Typosquatting (`rules/typosquat.py`)
For every declared dependency not itself in the corpus, compare against the corpus for its ecosystem:
- **Damerau-Levenshtein distance 1–2** from a popular package; threshold scales with name length (distance 1 on a ≤6-char name is a much stronger signal than on a 20-char name).
- **Keyboard-adjacency substitutions** (q↔w, i↔o, m↔n) weighted above random substitutions.
- **Homoglyphs/confusables** (0↔o, 1↔l, rn↔m) and **separator variants** (`python-dateutil` vs `python_dateutil` pattern, dots vs hyphens).
- **Namespace tricks** (npm scope stripping: `@types/lodash` vs `types-lodash`).
Confidence gradient (encode it): distance-1 keyboard-adjacent to a top-100 package → HIGH; distance-2 plain to top-5000 → LOW.

### R2 — Dependency Confusion (`rules/confusion.py`)
- User-supplied internal namespace patterns (`--internal-prefix mycorp-` or config file): flag any matching dependency that would resolve from a public registry.
- Without config: flag heuristic internal-looking names (`corp`, `internal`, `private`, domain-like prefixes) at LOW confidence only.
- Flag mixed-registry lockfiles: same-scope packages resolving partly from a private registry URL and partly from the public one.

### R3 — Install-Time Behavior (`rules/behavior.py`) — the deepest rule set
Statically analyze install-hook code: npm `preinstall/install/postinstall` (and JS files they invoke), PyPI `setup.py`/`setup.cfg` custom commands, Cargo `build.rs`. Each a separately named rule with an FP note:
- **B1 Network at install:** HTTP client usage, raw sockets, DNS APIs, curl/wget invocations inside install hooks.
- **B2 Environment harvesting:** bulk enumeration of `process.env` / `os.environ` (not single-variable reads).
- **B3 Credential-path access:** references to `~/.ssh`, `~/.aws/credentials`, `~/.npmrc`, `~/.pypirc`, browser-profile or keychain paths.
- **B4 Obfuscation:** large base64/hex literals (length threshold), `eval`/`exec`/`Function()` applied to decoded or concatenated strings, char-code assembly, abnormally high string entropy in short scripts.
- **B5 Payload drop:** writing executable files, chmod +x, spawning shells from install context.
- **B6 Persistence gestures:** writes to shell rc files, crontab, startup paths from install context.
- **B7 Combination escalation:** defined pairs escalate severity — B1+B2 (network + env harvest) or B1+B3 in the same script → CRITICAL. Combination rules are where the real detection value lives; single signals are often innocent (telemetry, legitimate build downloads) — the FP notes must say so.

### R4 — Lockfile Integrity (`rules/lockfile.py`)
- **Drift:** packages in lockfile absent from the manifest graph, or versions incompatible with declared ranges.
- **Integrity hashes:** missing integrity fields where the format supports them; algorithm downgrades (sha1 where sha512 is standard).
- **Registry URLs:** resolved URLs pointing at non-standard registries; `http://` where `https://` is standard; IP-literal registry hosts.
- **go.sum / Cargo.lock:** missing entries for declared modules; malformed hash lines.

### R5 — Structural Signals (`rules/structure.py`) — offline-derivable only
- Version anomalies visible in the lockfile: one dependency pinned wildly ahead of its ecosystem siblings (hijacks often ship as sudden major bumps).
- Unusually deep transitive chains terminating in single-package namespaces.
- Explicitly document that richer signals (maintainer changes, publish timestamps, download counts) require registry APIs and are OUT of scope offline — stated in Limitations, never faked.

---

## RISK MODEL (`core/risk.py`)

- Each rule fires with base severity (INFO/LOW/MEDIUM/HIGH/CRITICAL) + confidence.
- **Combination escalations** are first-class (the B7 mechanism, extensible to cross-rule pairs like R1 typosquat + R3 any-behavior on the same package → escalate).
- Priority P0–P3 = deterministic function of (max severity, confidence, count of independent corroborating rules on the same package). Two independent MEDIUMs on one package outrank one isolated LOW-confidence HIGH — encode exactly that.
- Project-level **supply-chain risk score 0–100**, transparent formula, documented in the report footer.
- The full (rule combination → expected priority) truth table lives in tests.

---

## OUTPUT EMITTERS

1. **JSON** — canonical: metadata, per-package findings (rule id, evidence file:line, matched snippet [inert by construction], confidence, severity, remediation), project score. Deterministic ordering (priority, package, rule).
2. **HTML** — single self-contained file, inline CSS, no CDN: executive summary (score, priority counts, headline finding), findings table with confidence visibly marked, per-ecosystem breakdown, full findings with evidence + concrete remediation ("remove `requets`; pin the intended `requests`"), methodology + limitations footer. Readable by a security lead, not just the author.
3. **SARIF 2.1.0** — one rule per detection rule, one result per finding, physical locations. CI code-scanning ready.

`--format all`, `--out DIR`, `--fail-on P0..P3` exit-code gate.

---

## CLI CONTRACT

```
stowscan scan <path> [--format json|html|sarif|all] [--out DIR]
                     [--fail-on P0|P1|P2|P3]
                     [--ecosystems npm,pypi,go,cargo]
                     [--internal-prefix PREFIX]...
                     [--corpus PATH] [--quiet]
stowscan rules list        # print all rules with descriptions + false-positive notes
stowscan version
```
Defaults: scan cwd, HTML to `./stowscan-report/`, all ecosystems, respect `.gitignore`, size caps, binary skip, warn-and-continue on malformed files (a malformed manifest is itself worth a LOW finding, not a crash).

---

## POPULARITY CORPUS (`data/popularity/`)

Bundle static text lists of famous package names per ecosystem — the widely known top packages (lodash, express, react, axios; requests, numpy, flask, django; and equivalents for Go/Cargo). Names only, several hundred to a few thousand per ecosystem, drawn from general knowledge of famous packages (public common knowledge, not fabricated rankings — do not attach invented download counts). Version the corpus file; document that a stale corpus degrades typosquat recall; support `--corpus PATH` override.

---

## TESTING (mandatory; all fixtures INERT)

- Per ecosystem, a fixture project containing: (a) a synthetic typosquat near a corpus entry, (b) an internal-looking confusion candidate, (c) an install script with benign mimics of B1–B7 (echo statements, harmless decodes), (d) a tampered lockfile (drift + downgraded hash + odd registry URL), (e) nothing else harmful.
- One fully **clean** fixture project → zero findings above INFO, high score.
- Assert exact rule firings, confidences, severities, and that B1+B2 escalation demonstrably produces CRITICAL.
- Risk-model truth-table test; emitter determinism tests (byte-identical across two runs); edge cases (empty manifest, huge lockfile, malformed JSON/TOML, non-UTF-8, zero-dependency project).
- **The inertness guard, automated:** a test that scans the repo's own fixtures asserting no real-looking URLs with functional request code, no functional credential reads, no executable payloads — the repo polices itself.

---

## DOCUMENTATION

- `README.md`: the supply-chain threat in three sentences (typosquats, dependency confusion, install-hook malware); install; quickstart; sample-report walkthrough; extension pointer; explicit **Limitations** (offline = no registry-metadata signals; static = the obfuscation arms race favors attackers over time; heuristics = false positives, calibrated via confidence marks; a clean scan is evidence, not proof).
- `CONTRIBUTING.md`: adding an ecosystem via `base.Ecosystem`; adding a behavioral rule; the **inert-fixture policy stated as a hard rule**.
- `THREAT_MODEL.md` for Stowscan itself: it parses untrusted files — parser-hardening stance (never execute, size caps, graceful malformed input), the no-network guarantee, and what it does with the (potentially sensitive) paths it reads: nothing but local reporting.
- Apache-2.0 license.

---

## BUILD ORDER (single run)

1. Scaffold + pyproject + entry point.
2. `core/models.py`, `core/risk.py` + truth-table test, `core/corpus.py` + bundled corpus data.
3. `ecosystems/base.py`, then **npm end-to-end**: npm parser + all five rule modules against the npm fixture + minimal JSON emitter. Prove the whole pipeline on one ecosystem before fan-out.
4. Remaining ecosystems (pypi, go, cargo), each with fixture + test.
5. HTML + SARIF emitters + determinism tests.
6. Full CLI, `--fail-on` gating, robustness pass.
7. Edge cases + the inertness-guard test + a dry run on a real public project's manifests (expect mostly clean with some LOW noise; record the calibration observation honestly in docs).
8. CI: lint, type-check, tests, dogfood scan with expected exit codes.
9. Docs.
10. Self-check against acceptance criteria; report gaps truthfully — never claim false completion.

---

## ACCEPTANCE CRITERIA

- [ ] `pip install -e .` → `stowscan scan tests/fixtures/npm-project --format all` produces all three outputs with the known findings.
- [ ] Every ecosystem fixture detected with correct rules, confidence, severity; B1+B2 → CRITICAL escalation demonstrably fires.
- [ ] Clean fixture: zero findings above INFO, high score.
- [ ] Byte-deterministic output across runs, all formats.
- [ ] `--fail-on` exit codes correct; malformed files warn, never crash.
- [ ] Inertness-guard test passes: no functional malicious code anywhere in the repo.
- [ ] No fabricated CVEs/incidents/real-package accusations anywhere.
- [ ] No network calls at scan time.
- [ ] CI green including dogfood step; docs complete with honest Limitations.

Build the complete system now. Finish with a manifest of created files, truthful acceptance-criteria results, and exact install/run commands.
