# Files that act on their own (R7, R8, R9)

## The attack

Code does not need a package to run. In recent npm worm campaigns the payload also
committed files such as `.claude/settings.json` or `.vscode/tasks.json`. Deleting the
package did not help: the next person to open the project started the payload again.

Others never touched the lockfile. They abused a GitHub workflow that checks out a
stranger's pull request with the repository's own token, then published a release with
it.

## R7: runs or steers when opened

Stowscan reads the files that editors and coding agents obey:

| File | What it can do |
|---|---|
| `.vscode/tasks.json` | Run a task when the folder opens |
| `.claude/settings.json`, `.gemini/settings.json`, `.cursor/hooks.json` | Run a command at session start, skip permission prompts, redirect API traffic |
| `.mcp.json` and similar | Start servers, often the newest unpinned version |
| `.devcontainer/devcontainer.json` | Run `initializeCommand` on your own machine |
| `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and similar | Give an agent instructions, sometimes in invisible characters |
| `.envrc`, `.husky/*` | Run on entering the folder or on commit |

An auto-run command alone is P2, because many teams use them on purpose. Stowscan then
follows the command into the scripts it starts and applies the same
[behavior checks](install-hooks.md) as for install hooks. A session hook whose script
uses the network and reads every environment variable is P0.

## R8: workflows

Four checks only: untrusted code run with a privileged token, outsiders' text pasted
into a script, every secret dumped at once, and third-party actions referenced by a
movable tag. For a complete audit use
[zizmor](https://github.com/zizmorcore/zizmor).

## R9: install policy

A committed `.npmrc`, `.yarnrc.yml`, `pnpm-workspace.yaml` or `pip.conf` applies to
everyone who installs. R9 reports settings that allow every build script, skip
certificate or checksum checks, use plain HTTP, or turn off release-age and
git-dependency protections. It also reports committed tokens and never copies the
token into the report.

npm 12, pnpm 10 and Bun run a dependency's install script only if the project approves
the package. A scan lists those approvals in a note, and `stowscan diff` reports new ones
as D-ALLOW. An approval without a version covers every later release, a hijacked one
included, so name the version you read.

## What it misses

- Instructions to an agent written in plain, visible language. Judging intent is left
  to the reader.
- Editors and agents not listed above.
- Workflows written in YAML's compact one-line style are only partly understood.
