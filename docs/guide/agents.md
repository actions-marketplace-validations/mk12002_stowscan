# Coding agents

Coding assistants install packages, and sometimes suggest names that do not exist.
Attackers watch for those names and register them. Stowaway gives an agent a local,
offline way to check first.

## Connect it

Claude Code:

```sh
claude mcp add stowaway -- stowaway mcp
```

Clients configured with JSON:

```json
{
  "mcpServers": {
    "stowaway": { "command": "stowaway", "args": ["mcp"] }
  }
}
```

The server speaks the Model Context Protocol over standard input and output. It
opens no port and makes no network request.

| Tool | Does |
|---|---|
| `check_package` | Judges up to 200 names in one ecosystem |
| `scan_project` | Scans a local folder and returns the findings |

Agents do not always call a tool unprompted. One line in your `CLAUDE.md` or
`AGENTS.md` helps:

```text
Before adding or installing a dependency, call Stowaway's check_package tool.
Stop and ask if the result is anything but "known".
```

This is advice to the model, not a barrier. To enforce a rule, gate the pull
request in [CI](ci.md) as well.

## What the server returns

A scanned project could try to give the agent instructions. Results therefore never
contain file contents. Names and paths are stripped of control characters, cut
short, and marked as data.

## Agent settings inside a repository

Some malware needs no package at all. It commits a `.claude/settings.json` hook or a
`.vscode/tasks.json` task that runs when someone opens the folder. Scan a repository
before you open it:

```sh
git clone https://example.com/unfamiliar/repo && stowaway scan repo
```

The [R7 rules](../rules.md#r7) cover these files for Claude Code, Gemini CLI,
Cursor, VS Code and dev containers.
