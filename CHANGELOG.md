# Changelog

All notable changes to Stowscan are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] — 2026-12-26

### Changed

- **A project whose files could not be read no longer scores 99/100.** If nothing was readable, the
  result is *not analyzed* and coverage is `none`. An unreadable `.mcp.json`, agent settings file,
  `tasks.json` or `devcontainer.json` now counts as a gap; before, it passed without a word.
- A mistyped command such as `stowscan chekc npm x` gets a suggestion.

### Added

- **`stowscan compare OLD NEW`: what an update can do that the last release could not.** It reads all code of both releases and
  reports new hosts, e-mail recipients, install scripts, hidden code, secrets, started programs and dependencies, and nothing
  that was there before. Two files are compared offline; `npm:NAME@VERSION`, `pypi:` and `cargo:` releases are downloaded, checked against
  the registry's hash, and never run. Of 112 hijacked npm releases, every one that could be compared (104) is rated P0 or P1;
  of 331 ordinary updates, 1 ([evidence](docs/EVIDENCE.md#hijacked-updates)).
- **`stowscan diff BASE --contents`** does the same for every package that a lockfile change updates, for example in a Dependabot
  pull request. Names of private packages are not sent anywhere.
- **A new dependency is judged by its age.** When `compare`/`diff` can reach the registry, an added dependency that
  nobody widely uses and was first published in the last 30 days is HIGH (attackers publish, then pull in hours later);
  one settled for 180 days or more is MEDIUM. Private-registry names are never sent.
- **A bare public IP address that a program then contacts** is reported as a new host at HIGH, and a download followed
  by starting a program within the same stretch of code (U-SHELL) — the usual shape of a hijacked release fetching its
  second stage.
- Text decoded from base64 straight into a shell is reported in install scripts (R3-B4).
- **Python lockfile swaps.** R4-MISMATCH now covers `uv.lock`, `poetry.lock`, `pdm.lock` and `pylock.toml`: an
  entry whose file belongs to another package or version is P0. In 0.2.0 this check was for npm only, and the
  documentation did not say so. R4-HASH reports a listed file without a hash, and R4-REGISTRY looks at the
  address of each file, not only at the registry the entry names.
- **Python build backends inside the project.** A file named with `backend-path` in `pyproject.toml`, and the build
  hooks of Hatch, Poetry and PDM, run during a build exactly like `setup.py`. They are now read like it; before,
  a backend that ran `curl ... | sh` scored 100.
- **Words split with `+`**, such as `'cu' + 'rl'`, are put together before the patterns are tried.
- **CycloneDX.** `--format cyclonedx` writes the packages a scan saw as a CycloneDX 1.6 inventory.
- **Rust procedural macros** are read like `build.rs`, because the compiler runs them.
- **npm 12 settings.** R9 reports `dangerously-allow-all-scripts` and `min-release-age=0`.
- **Who may run install scripts.** A scan lists the packages that npm `allowScripts`, pnpm
  `onlyBuiltDependencies` or `allowBuilds`, or Bun `trustedDependencies` approve. `stowscan diff`
  reports a new or widened approval as D-ALLOW.
- A GitLab CI job in the [CI guide](docs/guide/ci.md).
- A browser demo (`space/`) that runs the released package on the visitor's own machine. Nothing is uploaded.
- The GitHub release now carries the signed build provenance as a file.
- `server.json` and the name line in the README, so the MCP registry can list `stowscan mcp`.

### Fixed

- Names with Cyrillic, Greek, accented or full-width letters are compared with the Latin name they imitate.
  The documentation claimed that NFKC did this; it does not, and a full-width copy of a known name even
  passed as the real one.

### Accessibility

- The HTML report has readable contrast throughout, a dark mode, a print layout, table headers for
  screen readers and scrolling by keyboard.

### Security

- **`stowscan diff` could start a planted program on Windows.** With a `git.exe` in the project's folder, Windows
  runs that one instead of yours. Git is now taken only from the absolute folders in `PATH`.
- **The report could be written outside the project** through an output folder that the project planted as a link. Such a folder
  is refused with exit code 2.
- An install script that names thousands of files could stall a scan. It follows at most 400 names and says when there are more.
- The HTML report spells out control and text-direction characters.
- The container base image is pinned by digest.
- The web demo needs Gradio 6.34 or newer. The old minimum allowed versions with known vulnerabilities.

## [0.2.0] — 2026-12-20

### Breaking
- **Stowaway is now Stowscan.** The old name was taken on PyPI, npm and crates.io and
  belongs to a well-known penetration-testing tool. The package, the command and the
  import are all `stowscan`; settings move to `stowscan.toml`, `STOWSCAN_DATA_DIR`
  and `stowscan-report.*`.
- `stowscan scan` prints a readable report instead of writing an HTML file. Use
  `--format html` for the old behavior.
- **Baselines must be regenerated.** Format 2 also covers the reviewed content, so
  an accepted install script that later changes is reported again. A version 1 file
  suppresses nothing and says so.
- The JSON report has `schema_version: 2`. `project_score` is `null` when nothing
  could be analyzed, and `coverage` is new.
- The score caps what P2 and P3 can cost (30 and 10 points), so many small
  findings no longer look like an attack.
- A scanned project's `.gitignore` is ignored unless you pass
  `--respect-gitignore`. An untrusted project could use it to hide files.

### Security
- `stowscan diff` could be made to run a command by the `.git/config` of a hostile
  project. Git may no longer fetch missing objects or use any protocol.
- A link planted at the report's path could overwrite another file.
- `python -m stowscan` imported modules from the current folder.
- A named pipe in place of a manifest stopped the scan forever.
- A null byte or an overlong file name in a scanned file crashed the scan.
- `stowscan update` refuses redirects to plain HTTP and limits the real download size.
- HTML reports carry a content security policy, and Markdown reports escape backticks.
- GitHub Actions are pinned to commits, and releases carry build attestations.

### Added
- `stowscan` alone scans the current folder, and `stowscan PATH` scans another one.
- `stowscan diff`: what a branch or pull request changes, with checks for changed
  contents under the same version, new install scripts and moved downloads.
- `stowscan check`: judge package names before installing them.
- `stowscan package.tgz`: look inside a package file before installing it.
- `--ai PROVIDER:MODEL`: an optional explanation by a language model, from OpenAI,
  Anthropic, Gemini, OpenRouter, Azure, Groq, Mistral, DeepSeek, a local Ollama or any
  compatible server. `--ai-preview` shows what would be sent.
- `tools/watch_registries.py`: scan the newest npm and PyPI packages. What it found led to
  these changes: data hidden in DNS lookups is reported; `setup.py` inside a package is no
  longer taken for an installer; workflow rules know about approval checks and about the
  guard in `actions/checkout`; PyTorch's own index is trusted.
- A benchmark on real malware, with [published results](docs/EVIDENCE.md).
- `stowscan update`: download newer malicious-package data. The only command that
  uses the network.
- `stowscan explain`: what a rule means and when it is wrong.
- `stowscan mcp`: a local Model Context Protocol server for coding agents.
- **R6** known-malicious packages, with 52,000 names included.
- **R7** files that run code or steer an agent when a project is opened, **R8**
  dangerous GitHub workflows, **R9** weakened install settings and committed tokens.
- **R1-ALIAS**, **R2-INDEX**, **R3-B8** (host reconnaissance), **R4-MISMATCH** (a
  lockfile entry that installs something else) and **R4-SOURCE** (unpinned git and
  URL sources).
- **R3-B9** known drop points (webhook and callback services) and **R5-OUTSIDE**
  (a published package that pulls code from git or a plain address).
- Signs found in real attacks: remote shells, `rundll32` and similar tools, packed code
  next to `eval`, `.pth` files that start programs, commands in `binding.gyp`.
- The main file of npm packages and `__init__.py` of Python packages are checked for
  signs that no ordinary library shows.
- Install scripts of packages in `node_modules`, and startup files in virtual
  environments, are analyzed.
- Lockfiles: Yarn Berry, pnpm 5 to 9, `bun.lock`, uv, PDM, Pipenv, `pylock.toml`.
- Terminal and Markdown reports, `stowscan.toml`, `--exclude`, `--ignore-rule`,
  `--trusted-registry`, `--require-complete`.
- A GitHub Action, a pre-commit hook and a Dockerfile.
- `-v` / `--verbose`, the examples, the documentation site, `SECURITY.md` and
  `CODE_OF_CONDUCT.md`.

### Fixed
- A project with nothing Stowscan can read scored a clean 100. It now has no score.
- Transitive dependencies in lockfiles were not checked for typosquats.
- Install hooks were followed only for simple `node file.js` commands. Chained
  commands, `npm run`, other runtimes and relative imports are now followed.
- Scripts started by other scripts, and helper modules imported by `setup.py`, were
  not read.
- npm aliases and swapped lockfile entries went unnoticed.
- A base64 payload split over several string literals was found only by chance.
- Code inside comments triggered behavior rules.
- A malformed URL in a lockfile crashed the scan. It is now reported. If a parser
  still fails on a file, the scan goes on and lists that file as not covered.
- A version range that merely includes a bad release is a note, not an alarm.
- Evidence from minified files shows the match instead of the start of the line.
- `--exclude ./folder` and `--exclude folder/` excluded nothing.
- Links in the README were broken on the PyPI page.
- The package metadata now names its author.
- Some crafted files could make pattern matching very slow.
- Scanning many declared dependencies was slow: 1,000 took about 3.5 seconds and
  now take about 0.13.

### Changed
- The popular-package lists grew from 782 to 28,029 names, built by
  `tools/build_data.py`.
- The code moved to a `src/` layout.

## [0.1.0] — 2026-08-07

Initial public release. Offline software supply-chain integrity scanner for
**npm, PyPI, Go, and Cargo** — catches the attacks that have no CVE.

### Added
- **R1 Typosquatting** — Damerau-Levenshtein distance (length-scaled), keyboard
  adjacency, homoglyph folding, transpositions, plus structural transforms
  (prefix/suffix augmentation, token reordering, pluralization, delimiter
  folding, npm scope-strip).
- **R2 Dependency confusion** — internal-namespace names resolvable from public
  registries (`--internal-prefix`), and mixed-registry lockfiles.
- **R3 Install-time behavior (B1–B7)** — network at install, environment
  harvesting, credential-path access, obfuscation, payload drop (including
  decoded-payload magic-byte detection), and persistence — with pair-wise
  combination escalation to CRITICAL.
- **R4 Lockfile integrity** — manifest↔lock drift, missing/downgraded integrity
  hashes, registry-URL anomalies.
- **R5 Structural signals** — implausible version jumps, deep transitive chains.
- **Deterministic risk model** — per-package priorities (P0–P3) from severity +
  confidence + corroboration, with a transparent project-score formula.
- **Output formats** — canonical JSON, self-contained HTML (no external
  requests), and SARIF 2.1.0 with `partialFingerprints`.
- **CI merge gate** — `--fail-on {P0,P1,P2,P3}` with conventional exit codes.
- **Baseline suppression (VEX-lite)** — accept reviewed findings by stable
  fingerprint (`--write-baseline` / `--baseline`); fails open.
- **Parser hardening** — every read is root-confined and size-capped; malformed
  input yields a LOW finding, never a crash; `RecursionError` is caught; ReDoS
  and decode-amplification are mitigated.
- **Zero runtime dependencies** — standard library only, by design.

[Unreleased]: https://github.com/mk12002/stowscan/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/mk12002/stowscan/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mk12002/stowscan/releases/tag/v0.2.0
