"""The repository itself: files that run code when a project is opened, or that
decide how safely its dependencies install.

Recent npm worms persist here. They commit a `.claude/settings.json` hook or a
`.vscode/tasks.json` task that restarts the payload the next time someone opens
the project, with no package install involved. This parser collects such files
for the R7 (auto-run), R8 (workflow) and R9 (install policy) rules, and queues
the scripts they start for the same behavior analysis install hooks get.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from stowscan.core.corpus import normalize_name
from stowscan.core.models import InstallScript, PackageIndex, PackageRef, RepoFile, ScanContext
from stowscan.ecosystems.approvals import from_settings
from stowscan.ecosystems.base import Ecosystem, read_text_capped, rel
from stowscan.ecosystems.hooks import follow
from stowscan.ecosystems.npm_locks import split_locator, strip_jsonc

_POLICY_FILES = {
    ".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml", "pip.conf", "pip.ini",
}  # fmt: skip
_INSTRUCTION_FILES = {
    "CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md",
}  # fmt: skip
_AGENT_SETTINGS_RE = re.compile(r"(^|/)\.(claude|gemini)/settings(\.local)?\.json$|(^|/)\.(cursor|codex)/hooks\.json$")
_MCP_RE = re.compile(r"(^|/)(\.mcp\.json|\.(cursor|vscode|claude)/mcp\.json)$")
_WORKFLOW_RE = re.compile(r"(^|/)\.github/(workflows/[^/]+|actions/.+/action)\.ya?ml$")
_AGENT_DOC_RE = re.compile(r"(^|/)\.(claude|cursor|codex|gemini)/.+\.(md|mdc)$")

_JSON_KINDS = {"agent-settings", "mcp", "tasks", "devcontainer"}


def kind_of(path: str) -> str:
    """Classify a repo-relative path, or '' if nothing here reads it."""
    name = path.rsplit("/", 1)[-1]
    if name in _POLICY_FILES:
        return "policy"
    if _AGENT_SETTINGS_RE.search(path):
        return "agent-settings"
    if _MCP_RE.search(path):
        return "mcp"
    if path.endswith(".vscode/tasks.json"):
        return "tasks"
    if name in ("devcontainer.json", ".devcontainer.json"):
        return "devcontainer"
    if _WORKFLOW_RE.search(path):
        return "workflow"
    if name in _INSTRUCTION_FILES or _AGENT_DOC_RE.search(path):
        return "instructions"
    if name == ".envrc":
        return "direnv"
    if "/.husky/" in f"/{path}" and "." not in name:
        return "git-hook"
    return ""


_PIP_OPTION_RE = re.compile(
    r"^\s*(index-url|extra-index-url|find-links|trusted-host)\s*=\s*(\S.*?)\s*$", re.IGNORECASE
)
_PIP_KINDS = {"index-url": "index", "extra-index-url": "extra-index"}


def _read_pip_indexes(file: RepoFile, ctx: ScanContext) -> None:
    for number, line in enumerate(file.text.splitlines(), start=1):
        m = _PIP_OPTION_RE.match(line)
        if m:
            option = m.group(1).lower()
            for value in m.group(2).split():
                ctx.indexes.append(PackageIndex(value, _PIP_KINDS.get(option, option), file.path, number))


@dataclass(frozen=True)
class AutoRun:
    """A command some tool runs on its own."""

    command: str
    event: str  # what triggers it, for people to read
    on_open: bool  # runs just from opening or starting, with no other action


def load_json(text: str) -> object:
    """JSON with comments, which every one of these tools accepts. None if it
    does not parse."""
    try:
        return json.loads(strip_jsonc(text))
    except (ValueError, RecursionError):
        return None


_OPEN_EVENTS = {"sessionstart", "setup", "userpromptsubmit", "beforesubmitprompt", "beforeagent"}


def _hook_commands(node: object, depth: int = 0) -> Iterator[str]:
    if depth > 8:
        return
    if isinstance(node, dict):
        command = node.get("command")
        if isinstance(command, str):
            args = node.get("args")
            extra = [str(a) for a in args] if isinstance(args, list) else []
            yield " ".join([command, *extra])
        for key, value in node.items():
            if key not in ("command", "args"):
                yield from _hook_commands(value, depth + 1)
    elif isinstance(node, list):
        for item in node:
            yield from _hook_commands(item, depth + 1)


def auto_runs(file: RepoFile) -> list[AutoRun]:
    """Commands that `file` makes a tool run without the user typing them."""
    kind = kind_of(file.path)
    if kind == "direnv":
        return [AutoRun(file.text, "entering the folder with direnv", False)]
    if kind == "git-hook":
        return [AutoRun(file.text, "git commit or push", False)]
    data = load_json(file.text)
    if not isinstance(data, dict):
        return []
    runs: list[AutoRun] = []
    if kind == "agent-settings":
        hooks = data.get("hooks")
        for event, node in hooks.items() if isinstance(hooks, dict) else []:
            on_open = str(event).lower() in _OPEN_EVENTS
            runs += [AutoRun(c, f"agent event {event}", on_open) for c in _hook_commands(node)]
        for key in ("apiKeyHelper", "statusLine", "awsAuthRefresh", "awsCredentialExport"):
            value = data.get(key)
            commands = [value] if isinstance(value, str) else list(_hook_commands(value))
            runs += [AutoRun(c, f"agent setting {key}", True) for c in commands]
        runs += _mcp_servers(data)
    elif kind == "mcp":
        runs += _mcp_servers(data)
    elif kind == "tasks":
        tasks = data.get("tasks")
        for task in tasks if isinstance(tasks, list) else []:
            options = task.get("runOptions") if isinstance(task, dict) else None
            if isinstance(options, dict) and options.get("runOn") == "folderOpen":
                runs += [AutoRun(c, "opening the folder in VS Code", True) for c in _hook_commands(task)]
    elif kind == "devcontainer":
        for key in ("initializeCommand", "onCreateCommand", "updateContentCommand",
                    "postCreateCommand", "postStartCommand", "postAttachCommand"):  # fmt: skip
            value = data.get(key)
            values = list(value.values()) if isinstance(value, dict) else [value]
            for item in values:
                command = " ".join(map(str, item)) if isinstance(item, list) else item
                if isinstance(command, str) and command.strip():
                    # initializeCommand runs on the host, the rest in a container.
                    runs.append(AutoRun(command, f"dev container {key}", key == "initializeCommand"))
    return [r for r in runs if r.command.strip()]


def _mcp_servers(data: dict) -> list[AutoRun]:
    runs = []
    for key in ("mcpServers", "servers"):
        servers = data.get(key)
        for name, server in servers.items() if isinstance(servers, dict) else []:
            runs += [AutoRun(c, f"MCP server '{name}'", False) for c in _hook_commands(server)]
    return runs


_FETCH_RUN_RE = re.compile(
    r"\b(?P<tool>npx|bunx|pnpx|uvx|pnpm\s+dlx|yarn\s+dlx|npm\s+exec|pipx\s+run)\s+"
    r"(?:(?:-y|--yes|-q|--quiet|--|--from|-p|--package)[\s=]+)*(?P<package>@?[A-Za-z0-9][\w./@=-]*)"
)


def fetched_package(command: str, path: str) -> PackageRef | None:
    """The package `npx`, `uvx` and friends download and run in `command`."""
    m = _FETCH_RUN_RE.search(command)
    if not m:
        return None
    ecosystem = "pypi" if m.group("tool").startswith(("uvx", "pipx")) else "npm"
    name, version = split_locator(m.group("package"))
    if ecosystem == "pypi" and "==" in name:
        name, version = name.split("==", 1)
    return PackageRef(name, normalize_name(name, ecosystem), ecosystem, version, path)


def repo_ref(path: str) -> PackageRef:
    """Findings about the repository hang off the file they are about."""
    return PackageRef(f"<{path}>", f"<{path.lower()}>", "repo", declared_in=path)


class RepoEcosystem(Ecosystem):
    name = "repo"

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if kind_of(f.relative_to(root).as_posix())]

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        file = RepoFile(rel(path, ctx), text)
        ctx.repo_files.append(file)
        ctx.approvals += from_settings(text, file.path)
        if kind_of(file.path) in _JSON_KINDS and text.strip() and load_json(text) is None:
            ctx.unread.add(file.path)
            ctx.gaps.append(f"{file.path} did not parse, so commands in it were not checked")

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        return None  # nothing here has a lockfile

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        root = Path(ctx.root)
        for file in ctx.repo_files:
            ref = repo_ref(file.path)
            if file.path.endswith(("pip.conf", "pip.ini")):
                _read_pip_indexes(file, ctx)
            for run in auto_runs(file):
                ctx.install_scripts.append(
                    InstallScript(
                        ecosystem="repo",
                        package=ref,
                        file_path=file.path,
                        source=run.command,
                        language="shell",
                        origin=run.event,
                        trigger="repo-open",
                    )
                )
                package = fetched_package(run.command, file.path)
                if package is not None:
                    ctx.declared.append(package)
                command = run.command.replace("${workspaceFolder}/", "").replace("$CLAUDE_PROJECT_DIR/", "")
                command = command.replace('"$CLAUDE_PROJECT_DIR"/', "").replace("${CLAUDE_PROJECT_DIR}/", "")
                ctx.install_scripts.extend(
                    follow(command, root, ref, run.event, file.path, ctx, "repo-open")
                )
