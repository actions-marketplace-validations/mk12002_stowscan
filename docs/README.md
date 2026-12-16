# Documentation

Start with the [project README](../README.md).

| Page | Covers |
|---|---|
| [guide/ci.md](guide/ci.md) | GitHub Action, pre-commit, Docker, other CI |
| [guide/configuration.md](guide/configuration.md) | Settings, private packages, data updates |
| [guide/diff-and-check.md](guide/diff-and-check.md) | Checking a change or a package name |
| [guide/agents.md](guide/agents.md) | The MCP server for coding agents |
| [rules.md](rules.md) | Every rule and when it is wrong |
| [CALIBRATION.md](CALIBRATION.md) | Measured false alarms and their limits |
| [COMPARISON.md](COMPARISON.md) | Other tools and when to prefer them |
| [THREAT_MODEL.md](THREAT_MODEL.md) | How Stowscan protects itself |
| [architecture/](architecture/overview.md) | How the code is organized |
| [CONTRIBUTING.md](CONTRIBUTING.md), [RELEASING.md](RELEASING.md) | Working on Stowscan |
| [VISION.md](VISION.md) | Goals and what is out of scope |

`planning/` holds the original build plan from before version 0.1. It is history and
does not describe the current tool.

The screenshots in `images/` come from scanning `tests/fixtures/npm-project` with
`--internal-prefix mycorp-`.
