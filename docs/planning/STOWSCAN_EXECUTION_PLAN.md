# STOWSCAN — Detailed Phased Execution Plan

*A complete, phase-by-phase build plan for the Stowscan software supply-chain integrity scanner. Every phase has objectives, concrete tasks, deliverables, an acceptance gate, and its risks. Appendices carry the hard detail (rule catalog, scoring truth table, corpus design, output schemas, test matrix, CI). Do not advance past a phase until its gate passes.*

---

## 0. How To Use This Plan

**Dual execution modes.** Same as Lattice: hand Fable one phase at a time for control and early drift-catching, or hand it `STOWSCAN_BUILD_SPEC.md` for a single one-shot run and review the whole output against the gates. First build: staged.

**You own the gates.** A gate is a hard stop; its criteria must be demonstrably true before the next phase begins. A failed gate returns you inside the current phase, never forward.

**Spine-first, one-ecosystem-first.** Phases 1–2 build the risk model + corpus + data spine and prove the entire pipeline on **npm alone** before any fan-out. If the spine or the npm pipeline is wrong, nothing downstream can be right.

**The overriding rule that shapes this whole build:** every test fixture is an **inert benign mimic**. Stowscan detects malware; the repository never contains any. This constraint is not a footnote — it dictates fixture design in every phase and is enforced by an automated guard test (Phase 6).

---

## Guiding Principles (apply in every phase)

1. **Calibration over coverage.** A supply-chain scanner's fatal failure is crying wolf — one false CRITICAL on a popular package and teams disable it. Confidence marking and combination-escalation logic (single signals rarely fire high) are core, not polish.
2. **Every finding traceable** to a matched pattern at a real file:line/manifest entry.
3. **Static only, offline only, never execute.** Parsing untrusted package code that you run would itself be the vulnerability. Stowscan reads; it never runs scanned code and never touches the network at scan time.
4. **No fabricated threat intel; no real-package accusations.** Pattern knowledge is legitimate; invented CVEs, stats, and named-and-shamed real packages are not.
5. **Deterministic output** for CI diffability.
6. **The inert-fixture law.** No functional exfiltration, downloader, or persistence code exists in the repo — ever. Fixtures mimic shape, not function.

---

## Phase 0 — Foundations & Decisions

**Objective:** lock expensive-to-reverse decisions; stand up an empty-but-correct skeleton.

**Tasks**
- Repo + **Apache-2.0** license (patent grant matters for adoption).
- `pyproject.toml`: Python `>=3.11`, entry point `stowscan = "stowscan.cli:main"`.
- Dependency philosophy: **stdlib first** (a security tool's own dependency tree is an attack surface — every third-party dep justified in the README). TOML parsing uses stdlib `tomllib`; JSON is stdlib; keep it lean.
- Decide canonical package-name normalization (lowercase, separator-fold for comparison, but preserve original for display) — this choice underpins typosquat and corpus matching; settle now (Appendix C).
- Full directory skeleton (empty modules + docstrings) per the build-spec architecture.
- Dev tooling: `black`, `ruff`, `mypy`, `pytest`, coverage.
- `VISION.md`: what it is, who it's for (platform/security engineers gating CI, teams post-incident hardening their supply chain), and **non-goals** (not an SCA/CVE-matcher — it complements those; not a dynamic sandbox; not a license scanner).

**Gate 0:** `pip install -e .` works; `stowscan version` prints; `pytest` runs clean (zero tests); linter + type-checker pass; license + VISION committed.

**Risks:** dependency bloat (mitigate: stdlib default); normalization bikeshedding (mitigate: decide, record in Appendix C, move on).

---

## Phase 1 — The Spine: Models, Risk Model, Corpus

**Objective:** build the dependency-free core and the bundled data, fully tested, before any ecosystem parser or rule exists. Highest-care phase.

**Tasks**

*1a. `core/models.py`* — typed dataclasses:
- `PackageRef`: name (original + normalized), version/range, ecosystem, declared-in (manifest path), resolved-from (registry URL if known).
- `Finding`: rule_id, package (PackageRef), evidence (file_path, line, inert snippet), confidence (HIGH/MEDIUM/LOW), severity (INFO..CRITICAL), remediation (str).
- `RiskAssessment`: per-package aggregate — max severity, corroborating-rule count, priority (P0–P3), justification.
- `Report`: metadata (tool version, single generatedAt) + ordered findings + per-package assessments + project score + summary counts.
- Stable sort keys (priority, package, rule_id) for determinism.

*1b. `core/corpus.py` + `data/popularity/`* — load versioned static name-lists per ecosystem; `is_known(name, eco)` and `nearest(name, eco)` used by typosquat. Bundle the corpus (Appendix D). Support `--corpus PATH` override. Include internal-namespace config loading for dependency-confusion.

*1c. `core/risk.py`* — the scoring model (Appendix B truth table):
- Base severity + confidence per rule instance.
- **Combination-escalation registry:** named rule-pairs that escalate severity one level when they co-occur on the same package (B1+B2, B1+B3, R1+any-R3).
- `assess(package, findings) -> RiskAssessment`: priority as a deterministic function of (max severity, confidence, corroborating count).
- `project_score(report) -> int 0..100` with a documented, non-black-box formula.

**Tests (required for the gate):**
- Corpus: `is_known` true for bundled names; `nearest` returns expected close matches for crafted inputs.
- Risk: the full Appendix B truth table — every (rule combination → expected priority), including escalations and the "two MEDIUMs beat one low-confidence HIGH" case.
- Models: determinism under shuffle-then-sort.

**Gate 1:** truth-table test 100% green; corpus loads and matches; determinism holds. **No ecosystem parser or rule code exists yet.**

**Risks:** a wrong escalation rule silently mis-prioritizing everything (mitigate: the truth table is the spec, reviewed before lock); corpus too small → poor typosquat recall (mitigate: several hundred+ names per ecosystem, and document the recall/corpus relationship honestly).

---

## Phase 2 — Walking Skeleton: npm, End-to-End

**Objective:** prove discover → parse → all-five-rules → assess → emit on **npm only**, with a minimal JSON emitter. The riskiest integration; do it on one ecosystem before building three more parsers against an unproven pipeline.

**Tasks**
- `ecosystems/base.py`: the `Ecosystem` ABC — `discover(root)`, `parse_manifest`, `parse_lockfile`, `iter_install_scripts`.
- `ecosystems/npm_eco.py`: parse `package.json` (deps + scripts), `package-lock.json` (and detect yarn/pnpm lockfiles), extract `pre/install/postinstall` hook bodies and referenced JS files.
- All five rule modules, minimal but real, running against npm:
  - `typosquat.py` (Damerau-Levenshtein + keyboard adjacency + homoglyph, vs corpus)
  - `confusion.py` (internal-prefix + mixed-registry)
  - `behavior.py` (B1–B7 static patterns over install-hook code)
  - `lockfile.py` (drift + integrity + registry URL)
  - `structure.py` (version anomaly + chain depth)
- `core/engine.py` (minimal): discover → npm parser → rules → risk → Report.
- `emitters/json_emitter.py` (minimal, deterministic).
- `cli.py` (minimal): `stowscan scan <path> --format json`.
- **npm fixture** (`tests/fixtures/npm-project/`), fully inert: a synthetic typosquat dep, an internal-looking dep, a postinstall mimicking B1+B2 (echo-based "network" + harmless env enumeration), a tampered lockfile, and known-answer comments.

**Gate 2 (critical):** `stowscan scan tests/fixtures/npm-project --format json` finds exactly the known issues, at correct confidence/severity, with the **B1+B2 combination escalating to CRITICAL**, and the JSON is valid + deterministic across two runs. Pipeline proven → fan-out safe.

**Risks:** install-hook extraction missing indirectly-invoked JS (fixture must include a postinstall that calls a separate `.js`); coupling found late (that's precisely why this phase is isolated to one ecosystem).

---

## Phase 3 — Ecosystem Fan-Out

**Objective:** add the remaining ecosystems against the proven pipeline; one at a time, each fixture-tested.

**Tasks (one sub-cycle each):**
- `pypi_eco.py`: `requirements.txt`, `pyproject.toml` (`tomllib`), `poetry.lock`; **`setup.py` static analysis** — parse with `ast` for custom `cmdclass`/`install` overrides and module-level side-effect code (a classic PyPI install-time vector). AST match = higher confidence than regex.
- `go_eco.py`: `go.mod` (requires), `go.sum` (hash entries). Go has no arbitrary install hooks — focus rules on typosquat, confusion, and go.sum integrity/drift; document that behavioral rules are largely N/A for Go and why (honest scope).
- `cargo_eco.py`: `Cargo.toml`, `Cargo.lock`, and **`build.rs` static analysis** (Cargo's install-time execution vector) for B1–B7.
Each ships an inert fixture (typosquat + confusion + ecosystem-appropriate behavior + lockfile tamper) and a test asserting exact firings.

**Gate 3:** every ecosystem passes its fixture test; a whole-tree scan yields the complete known-answer set with no missed known issues and no misclassifications. False positives acceptable only if correctly LOW-confidence; false negatives on fixtures are not.

**Risks:** over-applying behavioral rules to Go where they don't fit (mitigate: per-ecosystem rule applicability is explicit); `setup.py`/`build.rs` parsing brittleness (mitigate: AST where possible, conservative regex fallback marked lower confidence).

---

## Phase 4 — Emitters: HTML + SARIF, JSON Hardening

**Objective:** complete all three outputs to production quality.

**Tasks**
- `html_emitter.py` (Appendix E): single self-contained file, inline CSS, no CDN. Executive summary (project score with formula explained, priority counts, headline finding), findings table with confidence visibly marked, per-ecosystem breakdown, full findings with inert evidence + concrete remediation, methodology + limitations footer. Security-lead-readable. Zero fabricated numbers.
- `sarif_emitter.py`: SARIF 2.1.0 — driver with one rule per detection rule, results with level + physical location, messages. Validates against the schema shape.
- Harden `json_emitter.py`: full field set, deterministic ordering.
- `--format all`, `--out DIR`.

**Gate 4:** HTML renders standalone with the network disabled and reads well to a non-author; SARIF validates and locates findings; JSON deterministic; `--format all` consistent across formats (same findings, same counts).

**Risks:** HTML overstating certainty (mitigate: confidence surfaced per row, low-confidence visibly caveated); SARIF drift (mitigate: validate in a test).

---

## Phase 5 — Orchestration, CLI, CI Gating

**Objective:** finish the CLI contract and make Stowscan CI-ready.

**Tasks (full CLI in Appendix F):**
- Flags: `--format`, `--out`, `--fail-on`, `--ecosystems`, `--internal-prefix` (repeatable), `--corpus`, `--quiet`.
- `--fail-on P0..P3`: exit non-zero when any finding at/above threshold — the merge gate.
- `stowscan rules list`: print every rule with description + FP note (transparency + selling point).
- Robustness: unreadable file → warn + continue; malformed manifest → LOW finding, not a crash; never let one bad file sink a whole scan.
- Performance: profile the walker on a mid-size monorepo; skip vendored trees (`node_modules` contents except declared-dep install scripts, `vendor`, `target`) sensibly.

**Gate 5:** `--fail-on P0` returns non-zero with a P0 present, zero otherwise; `--ecosystems`/`--internal-prefix` filter correctly; a malformed manifest yields a warning + LOW finding, not a crash; `rules list` prints the full catalog.

**Risks:** silent scan failures (mitigate: warn-and-continue with a skipped-files summary); scope creep toward full SCA/CVE matching (mitigate: VISION non-goals as the fence — Stowscan complements CVE scanners, doesn't replace them).

---

## Phase 6 — Testing, Hardening, Inertness Guard

**Objective:** raise confidence from "passes fixtures" to "trustworthy and safe."

**Tasks**
- Coverage: meaningful on `core/`, `rules/`, `corpus`; reasonable elsewhere.
- Determinism test across all three formats (byte-identical modulo timestamp).
- Edge cases: empty manifest, huge lockfile, malformed JSON/TOML, non-UTF-8, zero-dependency project, a project mixing multiple ecosystems, a package appearing in the lockfile but not the manifest.
- **The inertness guard (mandatory):** an automated test that scans the repo's own fixtures and asserts none contain functional network requests, functional credential reads, or executable payloads — only inert mimics. The repo polices its own safety.
- False-positive tuning: run on 3–5 **real** public projects' manifests; audit a sample; tune typosquat thresholds and confidence bands to real behavior; record FP characteristics honestly in docs.
- Parser fuzzing: malformed manifests/lockfiles must degrade gracefully, never execute anything, never crash the scan.

**Gate 6:** full suite green; determinism holds; inertness guard passes; real-project runs complete cleanly with mostly-clean + calibrated-LOW results; clean fixture scores high, tampered fixtures score low.

**Risks:** over-tuning to specific test repos (mitigate: audit variety; the rule set + corpus are the source of truth, not per-repo patches).

---

## Phase 7 — Packaging & CI/CD

**Objective:** trivially installable, self-verifying (Appendix H).

**Tasks**
- Finalize `pyproject.toml`; verify clean install in a fresh virtualenv.
- GitHub Actions: matrix over Python versions → install → `ruff` → `mypy` → `pytest` + coverage → **dogfood**: run Stowscan on its own fixtures asserting expected exit codes (the CRITICAL fixture must trip `--fail-on`).
- Release workflow (tag → build → optional PyPI). A tagged GitHub release with install-from-source is enough for v1.
- A copy-paste "Stowscan as a CI gate" snippet for other teams.

**Gate 7:** CI green on a clean checkout; fresh-venv install works; tagged release produced; the CI-gate snippet works when pasted.

**Risks:** environment-specific install bugs (mitigate: fresh-venv test); CI that doesn't run the tool (mitigate: dogfood step mandatory).

---

## Phase 8 — Documentation

**Objective:** documentation good enough that a stranger adopts it and a contributor extends it unaided.

**Tasks**
- `README.md`: the threat in three sentences (typosquats, dependency confusion, install-hook malware); install; quickstart; sample-report walkthrough; extension pointer; explicit **Limitations** (offline → no registry-metadata signals; static → obfuscation arms race; heuristics → calibrated false positives; clean scan = evidence, not proof; complements, not replaces, CVE/SCA tools).
- `CONTRIBUTING.md`: add an ecosystem via `base.Ecosystem`; add a behavioral rule; **the inert-fixture policy as a hard, stated rule.**
- `THREAT_MODEL.md` for Stowscan itself: parses untrusted input → never executes, size caps, graceful malformed handling, no-network guarantee, and local-only handling of sensitive paths it reads.
- Docstrings on every public function; the rule catalog commented with FP rationale; Apache-2.0.

**Gate 8:** a newcomer installs, runs, and interprets a report from the README alone; a contributor adds a trivial rule from CONTRIBUTING alone; Limitations present and honest.

**Risks:** overselling (mitigate: write Limitations first, unflinchingly).

---

## Phase 9 — Launch & Proof-of-Work

**Objective:** convert the tool into public credibility.

**Tasks**
- Run on several well-known public projects; capture honest results. **If you find something genuinely malicious in a real package: coordinate disclosure through the registry's security channel; never publicly name-and-shame unverified, never publish a working exploit.** This is a hard rule.
- Launch post (LinkedIn + longer README/blog section): the supply-chain problem, what Stowscan catches that CVE scanners don't, a real sample report, and honest limitations. Proof-of-work over proclamation; acknowledge prior art (existing supply-chain tools) and position on the offline + install-behavior + PQC-sibling angle.
- Tagged v0.1.0 + crisp changelog; optional 90-second demo GIF.
- File "good first issues" (add ecosystem X, add rule Y).

**Gate 9:** public, installable, documented; launch post links a reproducible run; ≥1 good-first-issue filed.

**Risks:** irresponsible disclosure (mitigate: coordinated disclosure, no naming unverified packages, no exploit publication); overclaiming novelty (mitigate: acknowledge prior art honestly).

---

## Phase 10 — Post-Launch Roadmap (demand-driven)

- **Optional online enrichment mode** (clearly separated, opt-in): registry metadata — publish dates, maintainer changes, download counts — the signals Phase-1 scope deliberately excluded. Keep the default fully offline.
- **More ecosystems:** RubyGems, Maven, NuGet, Composer — each a clean `Ecosystem` addition.
- **VEX-style suppression:** accept-and-annotate specific findings so CI stays intentionally green.
- **Reachability:** does an install hook actually run in the target's install path, or is the risky dep dev-only/optional? — the leap from "present" to "exploitable."
- **Pre-commit / IDE hooks:** shift-left.
- **Pairing with Lattice:** a combined "supply-chain + crypto-agility" report — the portfolio thesis made literal.

Each item = its own mini-cycle (spine exists; add a rule/ecosystem, fixture-test, gate, ship).

---

## Master Risk Register

| Risk | Phase | Severity | Mitigation |
|---|---|---|---|
| Functional malware in fixtures | all | Critical | Inert-fixture law + automated inertness guard (Phase 6) |
| False CRITICAL on a popular package erodes trust | 1,3,6 | High | Combination escalation + confidence bands + real-repo tuning |
| Executing scanned code during analysis | 2,3 | Critical | Static-only, AST parse never eval; fuzzed malformed inputs |
| Wrong escalation rule mis-prioritizes everything | 1 | High | Truth table reviewed before Gate 1 |
| Naming a real package as malicious | 9 | High | Coordinated disclosure; never publish unverified accusations |
| Network call sneaking into scan path | all | High | No-network guarantee + audit/test; enrichment is opt-in only, post-v1 |
| Scope creep into full CVE/SCA | 5 | Medium | VISION non-goals; position as complement |
| Corpus staleness → poor typosquat recall | 1,10 | Medium | Version corpus; document recall relationship; `--corpus` override |

---

## Master Definition of Done (v1)

- [ ] Clean-venv `pip install` → `stowscan scan <repo>` produces JSON + HTML + SARIF.
- [ ] All four ecosystems + all five rules pass fixture tests; B1+B2 → CRITICAL escalation fires.
- [ ] Risk truth table 100% green; escalation and corroboration logic verified.
- [ ] Deterministic output across runs in all formats.
- [ ] `--fail-on` gates correctly; malformed input never crashes.
- [ ] Inertness-guard test passes; no functional malicious code in the repo.
- [ ] No network calls at scan time; no fabricated intel; no unverified real-package accusations.
- [ ] CI green and dogfoods Stowscan on its own fixtures.
- [ ] README (honest Limitations), CONTRIBUTING (inert-fixture rule), THREAT_MODEL complete.
- [ ] Public tagged release + launch post linking a reproducible run.

---

# Appendix A — Rule Catalog (id · signal · base severity · confidence rubric · FP note)

**R1 Typosquat** · name distance 1–2 to a corpus package, not itself in corpus · MEDIUM (HIGH if distance-1 + keyboard-adjacent to top-100) · confidence scales with proximity + package popularity · *FP: legitimate forks and scoped re-publishes; short names collide innocently.*

**R2 Dependency confusion** · internal-namespace name resolvable from public registry, or mixed-registry lockfile · HIGH with explicit `--internal-prefix`; LOW on heuristic-only internal-looking names · *FP: companies do legitimately publish public packages under a brand prefix.*

**R3-B1 Network at install** · HTTP/socket/DNS/curl/wget in install hook · MEDIUM alone · *FP: legitimate native-module binary downloads at install.*
**R3-B2 Env harvesting** · bulk `env` enumeration in install hook · MEDIUM alone · *FP: build scripts reading a few known vars (single reads don't fire).*
**R3-B3 Credential-path access** · reads of ssh/aws/npmrc/keychain paths in install context · HIGH · *FP: rare and legitimate; still worth surfacing.*
**R3-B4 Obfuscation** · large base64/hex + eval/exec of decoded/assembled strings; high entropy in short scripts · HIGH · *FP: minified/bundled legitimate code (hence "in install hook" + entropy threshold).*
**R3-B5 Payload drop** · writing/chmod-ing executables, shell spawn from install · HIGH · *FP: legitimate toolchain setup.*
**R3-B6 Persistence** · writes to rc files/crontab/startup from install · HIGH · *FP: very rarely legitimate at install time.*
**R3-B7 Combination** · any two of B1/B2/B3 co-occurring in one script · **CRITICAL** · *FP: much rarer than any single signal — that's the point.*

**R4 Lockfile integrity** · manifest↔lock drift / missing-or-downgraded integrity hash / non-standard or http registry URL · HIGH for drift + registry swap, MEDIUM for hash downgrade · *FP: legitimate private mirrors (surfaced, not condemned).*

**R5 Structure** · lockfile-visible version anomaly / abnormal transitive depth · LOW–MEDIUM · *FP: monorepos and legitimately fast-moving deps.*

---

# Appendix B — Risk Scoring Truth Table (risk.py must satisfy)

| Findings on a package | Priority | Rationale |
|---|---|---|
| B1+B2 (or B1+B3) same script | **P0** | Combination → CRITICAL; strongest single-package signal |
| B3 or B5 or B6 alone, HIGH conf | **P0** | Credential access / payload / persistence at install |
| R1 typosquat HIGH + any R3 behavior | **P0** | Squatted name that also acts = near-certain malice |
| R2 confusion with explicit internal prefix | **P0** | Direct dependency-confusion exposure |
| R4 drift + registry-swap | **P1** | Strong tamper signal; verify before merge |
| B4 obfuscation alone, HIGH conf | **P1** | Suspicious but has innocent explanations |
| R1 typosquat HIGH conf, no behavior | **P1** | Likely-wrong dependency; fix the name |
| Two independent MEDIUMs on one package | **P1** | Corroboration outranks isolated single signals |
| One isolated LOW-confidence HIGH-severity | **P2** | Severity high but evidence weak → verify, don't block |
| R4 hash downgrade alone | **P2** | Hygiene issue; plan a fix |
| R5 structural anomaly alone | **P3** | Informational; investigate if paired |
| Clean / corpus-known / safe patterns | **None** | No action |

*Precedence: combination escalations resolve first; then max severity; confidence and corroboration break ties. Two independent MEDIUMs beat one low-confidence HIGH.*

---

# Appendix C — Name Normalization & Matching

- **Normalize for comparison:** lowercase; fold `_`/`.`→`-` (ecosystem-aware: PyPI treats `_`/`-`/`.` as equivalent; npm is stricter); strip npm scope for cross-checking scope tricks. **Preserve the original** for display and remediation text.
- **Typosquat match:** Damerau-Levenshtein on normalized names; length-scaled threshold (≤6 chars → distance 1 only; 7–15 → ≤2; >15 → ≤2 but require keyboard-adjacency or homoglyph to reduce noise). Keyboard-adjacency and homoglyph substitutions add confidence; both endpoints must not be corpus-known (else it's just two real packages).
- **Homoglyph set:** `0↔o, 1↔l/I, rn↔m, vv↔w, cl↔d` and common Unicode confusables.

---

# Appendix D — Popularity Corpus Design

- One versioned text file per ecosystem under `data/popularity/` (`npm.txt`, `pypi.txt`, `go.txt`, `cargo.txt`), names only, several hundred to a few thousand widely-known packages each, drawn from general knowledge of famous packages (public common knowledge — **no invented download counts or rankings attached**).
- Header comment: corpus version + a plain statement that recall depends on corpus freshness and users may supply `--corpus PATH`.
- Loader normalizes on read; membership + nearest-neighbor lookups back R1/R2.

---

# Appendix E — HTML Report Structure

1. **Header:** target path, scan time, tool version, ecosystems scanned.
2. **Executive band:** supply-chain risk score (0–100, prominent) + one-line formula explanation; counts by priority; headline sentence (e.g., "1 dependency shows install-time network + environment access — investigate before use").
3. **Priority table:** package, ecosystem, rules fired, confidence (visibly marked), severity, priority, remediation. Low-confidence rows caveated.
4. **Per-ecosystem breakdown:** counts + worst priority each.
5. **Full findings:** grouped by priority; inert evidence snippet + concrete remediation ("remove `requets`; pin `requests@^2`").
6. **Methodology & limitations footer:** scoring explained; offline/static/heuristic limits stated. Every number derives from real findings.

Single file, inline CSS, no external requests.

---

# Appendix F — CLI Reference

```
stowscan scan <path>
    --format {json,html,sarif,all}   default: html
    --out DIR                        default: ./stowscan-report
    --fail-on {P0,P1,P2,P3}          exit nonzero if findings >= threshold
    --ecosystems LIST                e.g. npm,pypi,go,cargo
    --internal-prefix PREFIX         repeatable; enables high-confidence confusion checks
    --corpus PATH                    override bundled popularity corpus
    --quiet
stowscan rules list                  print rule catalog + FP notes
stowscan version
```
Default excludes: `node_modules` contents (except declared-dep install scripts), `vendor`, `target`, `dist`, `.git`. Respects `.gitignore`. Size caps; malformed manifest → warn + LOW finding, continue.

---

# Appendix G — Test Matrix

| Suite | Asserts |
|---|---|
| Corpus | membership + nearest-neighbor on crafted inputs |
| Risk model | full Appendix B truth table incl. escalations + corroboration |
| Models | deterministic sort under shuffle |
| Per-ecosystem (×4) | exact rule firings, confidence, severity on inert fixtures |
| Behavior escalation | B1+B2 → CRITICAL demonstrably fires |
| Emitters (×3) | schema validity + byte-determinism across two runs |
| Engine | .gitignore + excludes honored, size caps, mixed-ecosystem project |
| Edge cases | empty/huge/malformed/non-UTF-8/zero-dep/lock-not-in-manifest |
| **Inertness guard** | no functional network/credential/payload code in any fixture |
| CLI | `--fail-on` exit codes; `--ecosystems`/`--internal-prefix` filtering; malformed-input resilience |
| Dogfood (CI) | Stowscan scans own fixtures; `--fail-on P0` trips on the CRITICAL fixture |

---

# Appendix H — GitHub Actions (shape)

```yaml
name: ci
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix: { python: ["3.11", "3.12"] }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "${{ matrix.python }}" }
      - run: pip install -e ".[dev]"
      - run: ruff check .
      - run: mypy stowscan
      - run: pytest --cov=stowscan --cov-report=term-missing
      # dogfood: the CRITICAL npm fixture must trip the gate
      - run: stowscan scan tests/fixtures/npm-project --fail-on P0 || test $? -eq 1
```

The final step **dogfoods** Stowscan: it must detect the fixture's P0 combination finding and exit non-zero, proving the gate end-to-end in CI.

---

*Build the spine and the risk truth table with disproportionate care, prove the pipeline on npm, then fan out. Every gate is a real stop. The inert-fixture law is absolute. Calibration — not raw detection — is what makes this tool trusted.*
