# Stowaway

**Is this repository safe to open, install and build?**

Stowaway scans a project for supply-chain attacks that have no CVE: known-malicious
packages, typosquats, dependency confusion, malicious install scripts, tampered
lockfiles, and files that run code the moment you open the folder. It covers
**npm, PyPI, Go and Cargo**.

<p>
  <a href="https://github.com/mk12002/Stowaway/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mk12002/Stowaway/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="License Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-green">
  <img alt="Runtime dependencies: 0" src="https://img.shields.io/badge/runtime%20deps-0-brightgreen">
  <img alt="Network during a scan: none" src="https://img.shields.io/badge/network%20during%20scan-none-brightgreen">
</p>

![Terminal output of a scan that stops a build](https://raw.githubusercontent.com/mk12002/Stowaway/main/docs/images/terminal.svg)

- **Offline.** A scan never uses the network, so it works in air-gapped CI and
  sends nothing about your project anywhere.
- **Static.** Scanned code is read, never run.
- **No dependencies.** Python's standard library only.
- **Honest.** It lists what it could not read instead of reporting a clean score.

## Install

Python 3.11 or newer.

```sh
pip install git+https://github.com/mk12002/Stowaway
```

Once 0.2.0 is on PyPI, `pip install stowaway-scan` or `uvx stowaway-scan scan`
will work too. The package is called **`stowaway-scan`** and the command is
`stowaway`. The package named `stowaway` on PyPI is an unrelated project.

## Use it

```sh
stowaway scan                         # scan this folder
stowaway diff origin/main             # only what this branch introduces
stowaway check npm lodash expresz     # judge names before you install them
stowaway explain R4-MISMATCH          # what a rule means, and when it is wrong
stowaway update                       # fetch newer malware data (the only online command)
```

### In pull requests

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write        # only for the comment
jobs:
  stowaway:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mk12002/Stowaway@v0.2.0
        with:
          base: ${{ github.event.pull_request.base.sha }}
          fail-on: P1
          comment: true
```

It reports the packages that changed and only the findings the pull request adds.
The [CI guide](docs/guide/ci.md) covers code scanning, pre-commit, Docker and
other CI systems.

### With a coding agent

Assistants sometimes suggest packages that do not exist, and attackers register
those names. `stowaway mcp` is a local
[Model Context Protocol](https://modelcontextprotocol.io) server that lets an
agent check a name before installing it:

```sh
claude mcp add stowaway -- stowaway mcp
```

Setup for other clients is in [Coding agents](docs/guide/agents.md).

## What it finds

| Rule | Finds |
|---|---|
| **R1** Typosquats | Names one slip away from a popular package, look-alike characters, and aliases that hide another package |
| **R2** Dependency confusion | Internal names that can resolve publicly, and unsafe extra indexes |
| **R3** Install-time behavior | Install scripts, and the files they load, that use the network, collect secrets, hide code, drop programs or persist |
| **R4** Lockfile integrity | Entries that install a different package than they claim, odd registries, missing hashes, unpinned git sources, drift |
| **R5** Structure | Implausible versions and very deep dependency chains |
| **R6** Known malware | Names and versions in public malicious-package datasets (52,000 names included) |
| **R7** Runs when opened | VS Code tasks, agent hooks, dev containers and MCP servers that start by themselves; hidden text in agent instructions |
| **R8** Workflow mistakes | The GitHub Actions errors behind real package compromises |
| **R9** Install policy | Settings that switch off install protections, and committed registry tokens |
| **D** Change checks | With `diff`: same version but new contents, a new install script, a moved download |

Full descriptions and known false positives are in the
[rule reference](docs/rules.md).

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

The same options work for `scan` and `diff`.

| Option | Effect |
|---|---|
| `--format LIST` | Any of `text` (default), `json`, `html`, `sarif`, `markdown`, or `all` |
| `--out DIR` | Where files go (default `./stowaway-report`); `-` prints one format |
| `--fail-on P0..P3` | Exit 1 at or above this priority |
| `--require-complete` | Exit 1 if anything could not be read |
| `--baseline FILE` | Hide findings you have reviewed and accepted |
| `--config FILE` | Read settings from a [`stowaway.toml`](examples/stowaway.toml) |
| `--internal-prefix PREFIX` | Your private package names; repeatable |
| `--trusted-registry HOST` | Your private registry or mirror; repeatable |
| `--exclude GLOB` | Skip files or folders; repeatable |
| `--ignore-rule RULE` | Drop one rule; repeatable |
| `--ecosystems LIST` | Subset of `npm,pypi,go,cargo,repo` |
| `--corpus DIR` | Your own popular-package lists |
| `--quiet`, `-v` | Less or more output |

`scan` also takes `--write-baseline FILE`, `--no-installed` and
`--respect-gitignore`. `diff` takes `--head REF`. Details are in
[Configuration](docs/guide/configuration.md).

## How well does it work?

Measured on this version. The [calibration page](docs/CALIBRATION.md) has the
method, the limits and the commands to repeat it.

- **False alarms on names:** of 12,000 popular packages the name matcher had never
  seen, 15 (0.13%) were rated serious enough to fail a build at P1.
- **False alarms on install scripts:** among 1,594 npm packages installed from the
  registry, none was P0 and three were P1. All three download a program while
  installing.
- **Speed:** about 0.6 seconds for a lockfile with 5,000 packages.

There is **no independent measurement of how much real malware it catches** yet.
The tests prove each rule fires on harmless imitations of known attacks, which is
not the same thing.

## Limits

- A clean scan is evidence, not proof. Determined obfuscation can get past static
  checks.
- It cannot see registry facts such as package age, new maintainers or download
  counts, because those need the network.
- It does not look for CVEs. Use it next to `npm audit`, `pip-audit` or
  OSV-Scanner.
- Install scripts are read only from `node_modules`. To check dependencies before
  they run, use `npm ci --ignore-scripts`, then `stowaway scan`.
- RubyGems, Maven, Gradle, NuGet, Composer and others are detected and listed as
  not covered.

See [how it compares](docs/COMPARISON.md) with GuardDog, OSV-Scanner, zizmor and
others, including when to prefer them.

## Use it from Python

```python
from stowaway.core.corpus import load_corpus
from stowaway.core.engine import scan

report = scan("path/to/project", load_corpus(internal_prefixes=("@mycorp/",)))
print(report.coverage, report.project_score, report.priority_counts())
for f in report.findings:
    print(f.rule_id, f.package.name, f.severity, f.confidence, f.evidence.file_path)
```

More in [`examples/`](examples/).

## Documentation

- Guides: [CI](docs/guide/ci.md), [configuration](docs/guide/configuration.md),
  [diff and check](docs/guide/diff-and-check.md), [coding agents](docs/guide/agents.md)
- [Rule reference](docs/rules.md), [calibration](docs/CALIBRATION.md),
  [comparison](docs/COMPARISON.md), [vision](docs/VISION.md)
- [Architecture](docs/architecture/overview.md), [threat model](docs/THREAT_MODEL.md),
  [security policy](SECURITY.md)
- [Contributing](docs/CONTRIBUTING.md), [changelog](CHANGELOG.md)

This repository contains no malware. Every test fixture is a harmless imitation,
and [a test](tests/test_inertness_guard.py) enforces that.

## Roadmap

1. A public benchmark against GuardDog on real malicious samples.
2. Signed releases with build provenance.
3. RubyGems, Maven and NuGet.

## License

Apache-2.0, see [LICENSE](LICENSE). The bundled package lists come from other
projects and one is under CC BY-SA 4.0; see [NOTICE](NOTICE). To cite Stowaway, use
[CITATION.cff](CITATION.cff).
