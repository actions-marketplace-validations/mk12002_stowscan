# Stowscan

**Is this repository safe to open, install and build?**

Stowscan scans a project for supply-chain attacks that have no CVE: known-malicious
packages, typosquats, dependency confusion, malicious install scripts, tampered
lockfiles, and files that run code the moment you open the folder. It covers npm,
PyPI, Go and Cargo.

The real Nx attack of August 2025, caught without the known-malware list:

![Scan of @nx/workspace 21.5.0: P0, it reads .npmrc and edits shell startup files](images/malware-nx.svg)

It was tested on 1,200 real malicious packages. [Evidence](EVIDENCE.md) shows the
results, the limits and how to repeat them.

A scan is offline and never runs the code it reads. Stowscan has no dependencies
beyond Python 3.11.

## Install

```sh
pip install stowscan
```

`uvx stowscan` runs it without installing anything.

## Start here

```sh
stowscan                              # scan this folder
stowscan some-package-1.0.0.tgz       # look inside a package before installing it
stowscan diff origin/main             # only what this branch introduces
stowscan check npm lodash expresz     # judge names before you install them
stowscan explain R4-MISMATCH          # what a rule means, and when it is wrong
```

| To | Read |
|---|---|
| Check every pull request | [Continuous integration](guide/ci.md) |
| Review a change or a package name | [Checking changes and names](guide/diff-and-check.md) |
| Have a model explain the findings | [AI review](guide/ai.md) |
| Look for new malware | [Hunting](guide/hunting.md) |
| Connect a coding agent | [Coding agents](guide/agents.md) |
| Add private packages, registries and exceptions | [Configuration](guide/configuration.md) |
| Look up a finding | [Rule reference](rules.md) |
| Decide whether to trust it | [Evidence](EVIDENCE.md), [calibration](CALIBRATION.md) and [threat model](THREAT_MODEL.md) |
| Choose between tools | [Comparison](COMPARISON.md) |
| Change the code | [Architecture](architecture/overview.md) and [contributing](CONTRIBUTING.md) |

## Reports

The default is text in the terminal. `--format` adds JSON, SARIF for code scanning, a CycloneDX SBOM,
Markdown for pull requests, and a single HTML file to hand to someone else:

![HTML report: summary and findings by package](images/report-hero.png)

Created and maintained by [Mohit Kumar](https://github.com/mk12002) (ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)).
