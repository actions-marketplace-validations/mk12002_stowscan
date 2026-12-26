# Stowscan

<!-- mcp-name: io.github.mk12002/stowscan -->

**Is this repository safe to open, install and build?**

[![PyPI](https://img.shields.io/pypi/v/stowscan)](https://pypi.org/project/stowscan/)
[![CI](https://github.com/mk12002/stowscan/actions/workflows/ci.yml/badge.svg)](https://github.com/mk12002/stowscan/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mk12002/stowscan/badge)](https://scorecard.dev/viewer/?uri=github.com/mk12002/stowscan)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/mk12002/stowscan/blob/main/LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25449494.svg)](https://doi.org/10.5281/zenodo.25449494)
![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20deps-0-brightgreen)

**[Documentation](https://mk12002.github.io/stowscan/)** ·
**[Evidence](https://github.com/mk12002/stowscan/blob/main/docs/EVIDENCE.md)** ·
[Use it in CI](#use-it-in-ci) ·
[Security](https://github.com/mk12002/stowscan/blob/main/SECURITY.md)

Stowscan scans a project for supply-chain attacks that have no CVE: known-malicious
packages, typosquats, dependency confusion, malicious install scripts, tampered
lockfiles, and files that run code the moment you open the folder. It covers
**npm, PyPI, Go and Cargo**.

**Tested on 1,200 real malicious packages it had not been tuned on, with its
known-malware list switched off.** Of those that run code at install, it stopped 95% of
hijacked npm packages, 85% of malicious npm packages and 84% of malicious PyPI packages.
Among 737 popular clean packages it raised 7 such alarms.
[See the evidence and its limits](https://github.com/mk12002/stowscan/blob/main/docs/EVIDENCE.md).

**Then pointed at 6,687 newly published packages.** It gave one the top alarm, P0. That
one was real malware, [nine hours old](https://github.com/mk12002/stowscan/blob/main/docs/EVIDENCE.md#newly-published-packages).

![Four real runs: the Nx attack of August 2025, a swapped lockfile URL, a folder that runs code when opened, and misspelled package names](https://raw.githubusercontent.com/mk12002/stowscan/main/docs/images/demo.svg)

- **Offline.** It works in air-gapped CI and sends nothing about your project anywhere,
  unless you ask for an [AI review](https://github.com/mk12002/stowscan/blob/main/docs/guide/ai.md).
- **Static.** Scanned code is read, never run.
- **No dependencies.** Python's standard library only.
- **Honest.** It lists what it could not read instead of reporting a clean score.

## Install

Python 3.11 or newer.

```sh
pip install stowscan
```

Or run it without installing anything: `uvx stowscan`. The newest code, before a release:
`pip install git+https://github.com/mk12002/stowscan`.

## Quickstart

```sh
stowscan                              # scan this folder
stowscan path/to/project              # scan another one
stowscan some-package-1.0.0.tgz       # look inside a package before installing it
stowscan diff origin/main             # only what this branch introduces
stowscan compare npm:axios@1.13.0 1.13.1   # what the update can do that the old release could not
stowscan check npm lodash expresz     # judge names before you install them
stowscan explain R4-MISMATCH          # what a rule means, and when it is wrong
stowscan update                       # fetch newer malware data (uses the network)
```

`npm pack NAME` or `pip download --no-deps NAME` fetches a package without installing
it. Wheels, `.tar.gz`, `.crate` and `.zip` files work too.

**A pull request swaps one URL in a lockfile.** No version changes, so a review would
miss it:

![stowscan diff reports P0: the entry for lodash installs another package](https://raw.githubusercontent.com/mk12002/stowscan/main/docs/images/demo-diff.svg)

**A patch release adds one line.** In September 2025 an e-mail package began to copy every message to its
author. `compare` reads both releases and reports only what is new:

![stowscan compare reports P1: the new release sends e-mail to an address the old one did not have](https://raw.githubusercontent.com/mk12002/stowscan/main/docs/images/demo-compare.svg)

`stowscan diff origin/main --contents` does this for every package a pull request updates. Of 112 real hijacked npm
releases that were not used to write the rules, it rated every one it could compare (104) P0 or P1. Of 331 ordinary
updates it was 1 ([how it was measured](https://github.com/mk12002/stowscan/blob/main/docs/EVIDENCE.md#hijacked-updates)).

**A folder runs code when you open it** in VS Code or a coding agent:

![Scan of a hostile folder: two files start a script without asking, both P0](https://raw.githubusercontent.com/mk12002/stowscan/main/docs/images/demo-open.svg)

### Use it in CI

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write        # only for the comment
jobs:
  stowscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: mk12002/stowscan@v0.3.0
        with:
          base: ${{ github.event.pull_request.base.sha }}
          fail-on: P1
          comment: true
```

It reports the packages that changed and only the findings the pull request adds.
The [CI guide](https://github.com/mk12002/stowscan/blob/main/docs/guide/ci.md) covers code scanning, pre-commit, Docker and
other CI systems.

### With a coding agent

Assistants sometimes suggest packages that do not exist, and attackers register
those names. `stowscan mcp` is a local
[Model Context Protocol](https://modelcontextprotocol.io) server that lets an
agent check a name before installing it:

```sh
claude mcp add stowscan -- stowscan mcp
```

Setup for other clients is in [Coding agents](https://github.com/mk12002/stowscan/blob/main/docs/guide/agents.md).

### With an AI review, if you want one

The explanations in a report are written by hand, one per rule. No AI is involved
unless you add `--ai` with a provider of your choice:

```sh
stowscan package.tgz --ai openai:MODEL       # or anthropic, gemini, openrouter, azure, groq, mistral, deepseek
stowscan package.tgz --ai ollama:MODEL       # runs on your computer; nothing leaves it
stowscan package.tgz --ai openai --ai-preview   # show what would be sent, and send nothing
```

The model explains what the code does. It can never change a priority or pass a gate,
because malware can contain text written to fool it. Details are in
[AI review](https://github.com/mk12002/stowscan/blob/main/docs/guide/ai.md).

## What it finds

| Rule | Finds |
|---|---|
| **R1** Typosquats | Names one slip away from a popular package, look-alike characters, and aliases that hide another package |
| **R2** Dependency confusion | Internal names that can resolve publicly, and unsafe extra indexes |
| **R3** Install-time behavior | Install scripts, and the files they load, that use the network, collect secrets, hide code, drop programs, persist or report to a stranger's inbox |
| **R4** Lockfile integrity | Entries that install a different package than they claim, odd registries, missing hashes, unpinned git sources, drift |
| **R5** Structure | Published packages that pull code from outside the registry, implausible versions and very deep chains |
| **R6** Known malware | Names and versions in public malicious-package datasets (52,000 names included) |
| **R7** Runs when opened | VS Code tasks, agent hooks, dev containers and MCP servers that start by themselves; hidden text in agent instructions |
| **R8** Workflow mistakes | The GitHub Actions errors behind real package compromises |
| **R9** Install policy | Settings that switch off install protections, and committed registry tokens |
| **D** Change checks | With `diff`: same version but new contents, a new install script, a moved download |
| **U** Update checks | With `compare` or `diff --contents`: new addresses, e-mail recipients, install code, hidden code, secrets, programs or dependencies that the last release did not have |

Full descriptions and known false positives are in the
[rule reference](https://github.com/mk12002/stowscan/blob/main/docs/rules.md).

**It reads** `package.json`, package-lock, Yarn (classic and Berry), pnpm, and
`bun.lock`; `requirements*.txt`, `pyproject.toml`, `setup.py`, Poetry, uv, PDM,
Pipenv and `pylock.toml`; `go.mod` and `go.sum`; `Cargo.toml`, `Cargo.lock` and
`build.rs`. It also reads the install scripts of packages already in
`node_modules`, and the startup files in a virtual environment.

## Reading the result

Each package with findings gets one priority:

| Priority | Meaning |
|---|---|
| **P0** stop | Strong evidence of an attack. Do not install. |
| **P1** investigate | A serious signal. Look before merging. |
| **P2** verify | Often legitimate. Worth one look. |
| **P3** note | For information. |

Combinations count for more than single signals. An install script that uses the
network is common; one that uses the network *and* reads every environment
variable is P0. The score starts at 100 and is
`100 − 40·P0 − 15·P1 − min(30, 5·P2) − min(10, P3)`, never below 0.

If something could not be read, the report says so under "not covered". If
nothing could be read, there is no score at all.

`--fail-on P1` makes the exit code 1 when a package is at P1 or worse. Exit
codes are 0 for passed, 1 for a tripped gate and 2 for a usage error.

## Options

The same options work for `scan`, `diff` and `compare`.

| Option | Effect |
|---|---|
| `--format LIST` | Any of `text` (default), `json`, `html`, `sarif`, `markdown`, `cyclonedx`, or `all` |
| `--out DIR` | Where files go (default `./stowscan-report`); `-` prints one format |
| `--fail-on P0..P3` | Exit 1 at or above this priority |
| `--require-complete` | Exit 1 if anything could not be read |
| `--baseline FILE` | Hide findings you have reviewed and accepted |
| `--config FILE` | Read settings from a [`stowscan.toml`](https://github.com/mk12002/stowscan/blob/main/examples/stowscan.toml) |
| `--internal-prefix PREFIX` | Your private package names; repeatable |
| `--trusted-registry HOST` | Your private registry or mirror; repeatable |
| `--exclude GLOB` | Skip files or folders; repeatable |
| `--ignore-rule RULE` | Drop one rule (`R4-HASH`) or a whole family (`R4`); repeatable |
| `--ecosystems LIST` | Subset of `npm,pypi,go,cargo,repo` |
| `--corpus DIR` | Your own popular-package lists |
| `--ai PROVIDER:MODEL` | Let a model explain the findings; never changes the result |
| `--ai-preview` | With `--ai`: show what would be sent, and send nothing |
| `--quiet`, `-v` | Less or more output |

`scan` also takes `--write-baseline FILE`, `--no-installed` and
`--respect-gitignore`. `diff` takes `--head REF` and `--contents`. Details are in
[Configuration](https://github.com/mk12002/stowscan/blob/main/docs/guide/configuration.md).

## How well does it work?

Measured on this version. [Evidence](https://github.com/mk12002/stowscan/blob/main/docs/EVIDENCE.md) has the method, the limits and
the commands to repeat it.

| Held-out packages that run code at install | Packages | Rated P0 or P1 | Any finding |
|---|---:|---:|---:|
| npm, hijacked | 313 | 95% | 99% |
| npm, malicious from the start | 237 | 85% | 91% |
| PyPI, malicious from the start | 370 | 84% | 91% |

One hijacking campaign can reuse a payload a hundred times. Counting each payload once,
the first row drops to 56% at P0 or P1, and 94% with any finding. Packages that do
nothing at install are harder: over all samples the three rows are 81%, 57% and 78%.

- **False alarms on clean packages:** 7 of 737 popular packages were rated P0 or P1.
- **False alarms on names:** of 12,000 popular packages the name matcher had never
  seen, 15 (0.13%) were rated serious enough to fail a build at P1.
- **False alarms on install scripts:** among 1,594 npm packages installed from the
  registry, none was P0 and three were P1. All three download a program while
  installing.
- **Real projects:** none of 30 well-known repositories has a P0.
- **Speed:** about 0.6 seconds for a lockfile with 5,000 packages.

No other scanner was run on the same files, so this is not a ranking.

## Use it from Python

```python
from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan

report = scan("path/to/project", load_corpus(internal_prefixes=("@mycorp/",)))
print(report.coverage, report.project_score, report.priority_counts())
for f in report.findings:
    print(f.rule_id, f.package.name, f.severity, f.confidence, f.evidence.file_path)
```

More in [`examples/`](https://github.com/mk12002/stowscan/tree/main/examples).

## Limitations

- A clean scan is evidence, not proof. Determined obfuscation can get past static
  checks.
- It cannot see registry facts such as package age, new maintainers or download
  counts, because those need the network.
- It does not look for CVEs. Use it next to `npm audit`, `pip-audit` or
  OSV-Scanner.
- It reads code that runs at install, during a build, when Python starts, or when a package is first
  imported, not every file of a package.
- It does not read code that runs because you start a tool yourself: a `Makefile`, `conftest.py`, test files
  or `npm run` scripts that no hook calls. Read those before you run `make` or `pytest` in a project you do not
  trust.
- Words split with `+` are put together, but text built from character arrays, variables or a cipher is not.
- Install scripts are read only from `node_modules`. To check dependencies before
  they run, use `npm ci --ignore-scripts`, then `stowscan scan`.
- RubyGems, Maven, Gradle, NuGet, Composer and others are detected and listed as
  not covered.

See [how it compares](https://github.com/mk12002/stowscan/blob/main/docs/COMPARISON.md) with GuardDog, OSV-Scanner, zizmor and
others, including when to prefer them.

## Security

Report a vulnerability in Stowscan privately through
[GitHub's private reporting](https://github.com/mk12002/stowscan/security/advisories/new), never in a public issue.
The policy is in [SECURITY.md](https://github.com/mk12002/stowscan/blob/main/SECURITY.md).
What Stowscan promises about its own safety is in the [threat model](https://github.com/mk12002/stowscan/blob/main/docs/THREAT_MODEL.md).

## Documentation

- Guides: [CI](https://github.com/mk12002/stowscan/blob/main/docs/guide/ci.md), [configuration](https://github.com/mk12002/stowscan/blob/main/docs/guide/configuration.md),
  [diff and check](https://github.com/mk12002/stowscan/blob/main/docs/guide/diff-and-check.md), [coding agents](https://github.com/mk12002/stowscan/blob/main/docs/guide/agents.md),
  [AI review](https://github.com/mk12002/stowscan/blob/main/docs/guide/ai.md), [hunting for new malware](https://github.com/mk12002/stowscan/blob/main/docs/guide/hunting.md)
- [Evidence](https://github.com/mk12002/stowscan/blob/main/docs/EVIDENCE.md), [rule reference](https://github.com/mk12002/stowscan/blob/main/docs/rules.md), [calibration](https://github.com/mk12002/stowscan/blob/main/docs/CALIBRATION.md),
  [comparison](https://github.com/mk12002/stowscan/blob/main/docs/COMPARISON.md), [vision](https://github.com/mk12002/stowscan/blob/main/docs/VISION.md)
- [Architecture](https://github.com/mk12002/stowscan/blob/main/docs/architecture/overview.md), [threat model](https://github.com/mk12002/stowscan/blob/main/docs/THREAT_MODEL.md),
  [security policy](https://github.com/mk12002/stowscan/blob/main/SECURITY.md)
- [Contributing](https://github.com/mk12002/stowscan/blob/main/docs/CONTRIBUTING.md), [changelog](https://github.com/mk12002/stowscan/blob/main/CHANGELOG.md)

This repository contains no malware. Every test fixture is a harmless imitation,
and [a test](https://github.com/mk12002/stowscan/blob/main/tests/test_inertness_guard.py) enforces that.

## Roadmap

1. The same benchmark for other scanners, side by side.
2. Reading the install scripts of Python packages from an existing environment.
3. RubyGems, Maven and NuGet.

## Contributing

The most useful thing you can send is a package that Stowscan got wrong: an
[issue](https://github.com/mk12002/stowscan/issues/new/choose) is enough. [CONTRIBUTING.md](https://github.com/mk12002/stowscan/blob/main/docs/CONTRIBUTING.md) shows how to add an
ecosystem or a rule.

## Citation

If you use Stowscan in research or tooling, please cite it. GitHub's **Cite this repository** button
reads [CITATION.cff](https://github.com/mk12002/stowscan/blob/main/CITATION.cff). This DOI always resolves to the latest version:

```bibtex
@software{kumar_stowscan,
  author    = {Kumar, Mohit},
  title     = {Stowscan: an offline software supply-chain integrity scanner},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25449494},
  url       = {https://github.com/mk12002/stowscan}
}
```

<!-- toolbox:start -->
## More tools from the same author

Stowscan is part of a family of open-source security scanners by [Mohit Kumar](https://github.com/mk12002),
built on the same principles: static analysis, offline by default, SARIF output for code scanning,
a GitHub Action, and the Apache-2.0 license.

| Tool | The question it answers | Install |
|---|---|---|
| [Hornwork](https://github.com/mk12002/Hornwork) | Is this AI agent setup (MCP servers, models, skills, hooks, `CLAUDE.md`) safe to run? | `pip install hornwork` |
| [Pipeward](https://github.com/mk12002/pipeward) | Can a pull request take over my CI/CD pipeline and its secrets? | `pip install pipeward` |
| [Permtrail](https://github.com/mk12002/permtrail) | Who in my Kubernetes cluster can become cluster-admin, and how? | `pip install permtrail` |
| [pqsift](https://github.com/mk12002/pqsift) | Which cryptography will quantum computers break, and what do I fix first? | `pip install pqsift` |
<!-- toolbox:end -->

## Author and license

Created and maintained by [Mohit Kumar](https://github.com/mk12002)
(ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)).

Licensed under [Apache-2.0](https://github.com/mk12002/stowscan/blob/main/LICENSE). If you redistribute it, keep the [LICENSE](https://github.com/mk12002/stowscan/blob/main/LICENSE) and
[NOTICE](https://github.com/mk12002/stowscan/blob/main/NOTICE) files. The bundled
package lists come from other projects and one is under CC BY-SA 4.0; NOTICE has the details.
