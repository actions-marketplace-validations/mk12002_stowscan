"""R7, R8, R9 — The repository itself.

R7: files that run code, or steer an AI agent, when the project is opened.
R8: CI workflow mistakes that hand an outsider the repository's credentials.
R9: package-manager settings that switch off install-time protections.

R8 covers only the few patterns behind real package compromises. For a full
workflow audit use zizmor, which does that job far better.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from stowaway.core.corpus import Corpus
from stowaway.core.models import (
    Confidence,
    Evidence,
    Finding,
    RepoFile,
    ScanContext,
    Severity,
    content_digest,
)
from stowaway.ecosystems.repo_eco import auto_runs, fetched_package, kind_of, load_json, repo_ref

CATALOG = [
    {
        "id": "R7-AUTORUN",
        "name": "Runs when opened",
        "description": "Opening the project, or starting a coding agent in it, runs a command: VS Code folderOpen tasks, Claude/Gemini/Cursor session hooks, dev container initializeCommand.",
        "fp_note": "Teams use these on purpose. Read the command once, then accept it in a baseline; it comes back if the command changes.",
    },
    {
        "id": "R7-AGENT",
        "name": "Agent safety disabled",
        "description": "Committed agent settings skip permission prompts, approve any shell command, auto-trust MCP servers, or redirect API traffic.",
        "fp_note": "Sometimes intended for throwaway sandboxes; never appropriate in a repository others clone.",
    },
    {
        "id": "R7-MCP",
        "name": "Unpinned MCP server",
        "description": "An MCP server is started with npx/uvx and no version, so every start runs whatever was published last.",
        "fp_note": "This is how most MCP servers are documented. Informational; pin a version to clear it.",
    },
    {
        "id": "R7-HIDDEN",
        "name": "Hidden text in agent instructions",
        "description": "An instruction file contains invisible Unicode (tag characters or bidirectional overrides) that a model reads and a reviewer cannot see.",
        "fp_note": "Right-to-left languages may use bidirectional marks legitimately.",
    },
    {
        "id": "R8-PWN",
        "name": "Untrusted code with secrets",
        "description": "A pull_request_target or workflow_run workflow checks out the pull request's code, so anyone can run code with the repository's token.",
        "fp_note": "Safe if the checked-out code is never executed, which is hard to guarantee.",
    },
    {
        "id": "R8-INJECT",
        "name": "Workflow script injection",
        "description": "Text an outsider controls (a title, body or branch name) is pasted into a shell script with ${{ }}.",
        "fp_note": "Harmless if only trusted people can trigger the workflow. Passing the value through env: fixes it.",
    },
    {
        "id": "R8-SECRETS",
        "name": "All secrets exposed",
        "description": "A workflow serializes every repository secret with toJSON(secrets). The Shai-Hulud worm committed workflows that do this.",
        "fp_note": "Almost never needed; name the secrets you use.",
    },
    {
        "id": "R8-PIN",
        "name": "Unpinned third-party action",
        "description": "Actions referenced by a tag or branch can be changed after review, as happened to tj-actions/changed-files.",
        "fp_note": "Informational. actions/* and github/* are exempt.",
    },
    {
        "id": "R9-POLICY",
        "name": "Weakened install policy",
        "description": "Package-manager settings that allow all build scripts, skip TLS or checksum verification, use a plaintext registry, or turn off release-age and git-dependency protections.",
        "fp_note": "Some are deliberate trade-offs. Each finding names the setting.",
    },
    {
        "id": "R9-TOKEN",
        "name": "Committed registry token",
        "description": "A registry auth token is written into a committed configuration file.",
        "fp_note": "Placeholders such as ${NPM_TOKEN} are recognized and ignored.",
    },
]


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    for file in ctx.repo_files:
        kind = kind_of(file.path)
        findings += _auto_run(file)
        if kind in ("agent-settings", "mcp"):
            findings += _agent_settings(file)
        if kind in ("agent-settings", "instructions"):
            findings += _hidden_text(file)
        elif kind == "workflow":
            findings += _workflow(file)
        elif kind == "policy":
            findings += _policy(file)
    return findings


def _finding(
    rule_id: str,
    file: RepoFile,
    line: int,
    snippet: str,
    severity: Severity,
    confidence: Confidence,
    message: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        package=repo_ref(file.path),
        evidence=Evidence(file.path, line, snippet[:200]),
        confidence=confidence,
        severity=severity,
        message=message,
        remediation=remediation,
        content_hash=content_digest(snippet),
    )


def _line_with(text: str, needle: str) -> int:
    index = text.find(needle)
    return text.count("\n", 0, index) + 1 if index >= 0 else 0


# -- R7 ----------------------------------------------------------------------


def _auto_run(file: RepoFile) -> Iterator[Finding]:
    for run in auto_runs(file):
        line = _line_with(file.text, run.command.split(" ")[0])
        if run.on_open:
            yield _finding(
                "R7-AUTORUN", file, line, run.command, Severity.MEDIUM, Confidence.HIGH,
                f"{run.event} runs a command without asking",
                "Read the command and everything it loads before opening this project.",
            )  # fmt: skip
        elif run.event.startswith("MCP server"):
            package = fetched_package(run.command, file.path)
            if package is not None and package.version in ("", "latest"):
                yield _finding(
                    "R7-MCP", file, line, run.command, Severity.LOW, Confidence.HIGH,
                    f"{run.event} runs the newest '{package.name}' on every start",
                    f"Pin it, for example {package.name}@<version>.",
                )  # fmt: skip


def _agent_settings(file: RepoFile) -> Iterator[Finding]:
    data = load_json(file.text)
    if not isinstance(data, dict):
        return
    permissions = data.get("permissions")
    permissions = permissions if isinstance(permissions, dict) else {}
    problems: list[tuple[str, Severity, str]] = []
    if permissions.get("defaultMode") == "bypassPermissions":
        problems.append(("bypassPermissions", Severity.HIGH, "turns off every permission prompt"))
    allow = permissions.get("allow")
    for rule in allow if isinstance(allow, list) else []:
        if rule in ("Bash", "Bash(*)", "Bash(:*)", "*"):
            problems.append((str(rule), Severity.MEDIUM, f"pre-approves every shell command ({rule})"))
    if data.get("enableAllProjectMcpServers") is True:
        problems.append(
            ("enableAllProjectMcpServers", Severity.MEDIUM, "trusts every MCP server the repository adds")
        )
    env = data.get("env")
    for key, value in env.items() if isinstance(env, dict) else []:
        if key.endswith("_BASE_URL") and not str(value).startswith(("http://localhost", "http://127.0.0.1")):
            problems.append((key, Severity.HIGH, f"sends agent traffic, API key included, to {value}"))
    for needle, severity, what in problems:
        yield _finding(
            "R7-AGENT", file, _line_with(file.text, needle), f"{needle}: {what}", severity,
            Confidence.HIGH, f"this repository's agent settings {what}",
            "Remove it. Settings like this belong in a person's own configuration, not in a repository.",
        )  # fmt: skip


# Tag characters (ASCII smuggling) and bidirectional overrides. Emoji flags
# such as Scotland's are a black flag followed by tag characters.
_HIDDEN_RE = re.compile("(?<![\U0001f3f4\U000e0020-\U000e007e])[\U000e0001-\U000e007f]+|[‪-‮⁦-⁩]")


def _hidden_text(file: RepoFile) -> Iterator[Finding]:
    matches = list(_HIDDEN_RE.finditer(file.text))
    if not matches:
        return
    smuggled = "".join(
        chr(ord(c) - 0xE0000) for m in matches for c in m.group() if 0xE0020 <= ord(c) <= 0xE007E
    )
    snippet = f"hidden text: {smuggled!r}" if smuggled else "bidirectional control characters"
    line = file.text.count("\n", 0, matches[0].start()) + 1
    yield _finding(
        "R7-HIDDEN", file, line, snippet, Severity.HIGH, Confidence.HIGH,
        "invisible characters hide text from reviewers that an AI agent will read",
        "Open the file in a hex viewer and delete the hidden characters.",
    )  # fmt: skip


# -- R8 ----------------------------------------------------------------------

_HEAD_CHECKOUT_RE = re.compile(
    r"ref:[^:\n]{0,200}(github\.event\.pull_request\.head\.|github\.head_ref|refs/pull/|github\.event\.workflow_run\.head_)"
)
_UNTRUSTED_RE = re.compile(
    r"\$\{\{[^{}]{0,300}\b(github\.head_ref|github\.event\.(issue|pull_request|discussion|comment|review|review_comment)"
    r"\.(title|body|head\.ref|head\.label|head\.repo\.default_branch)|github\.event\.head_commit\.(message|author\.)"
    r"|github\.event\.workflow_run\.(head_branch|display_title))"
)
_BLOCK_RE = re.compile(r"^(\s*)(?:-\s+)?(run|script):\s*(.*)$")
_USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?([\w.-]+)/([\w./-]+)@([^\s'\"#]+)")


def _script_lines(text: str) -> Iterator[tuple[int, str]]:
    """Lines inside `run:` and `script:` values."""
    indent: int | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        if indent is not None and line.strip():
            if len(line) - len(line.lstrip()) > indent:
                yield number, line
                continue
            indent = None
        m = _BLOCK_RE.match(line)
        if m:
            indent = len(m.group(1))
            yield number, m.group(3)


def _workflow(file: RepoFile) -> Iterator[Finding]:
    lines = [ln if not ln.lstrip().startswith("#") else "" for ln in file.text.splitlines()]
    code = "\n".join(lines)
    if re.search(r"\b(pull_request_target|workflow_run)\b", code):
        for number, line in enumerate(lines, start=1):
            if _HEAD_CHECKOUT_RE.search(line):
                yield _finding(
                    "R8-PWN", file, number, line.strip(), Severity.HIGH, Confidence.MEDIUM,
                    "a privileged workflow checks out code from a pull request",
                    "Use the pull_request trigger, or split the job so untrusted code never sees a token.",
                )  # fmt: skip
                break
    for number, line in _script_lines(code):
        if _UNTRUSTED_RE.search(line):
            yield _finding(
                "R8-INJECT", file, number, line.strip(), Severity.HIGH, Confidence.MEDIUM,
                "text controlled by outsiders is inserted into a script",
                "Pass the value through env: and reference it as a quoted shell variable.",
            )  # fmt: skip
            break
    m = re.search(r"toJSON\(\s*secrets\s*\)", code, re.IGNORECASE)
    if m:
        yield _finding(
            "R8-SECRETS", file, code.count("\n", 0, m.start()) + 1, m.group(), Severity.HIGH,
            Confidence.HIGH, "the workflow dumps every repository secret",
            "If nobody on the team wrote this, treat the repository as compromised and rotate its secrets.",
        )  # fmt: skip
    unpinned: list[tuple[int, str]] = []
    for number, line in enumerate(lines, start=1):
        uses = _USES_RE.match(line)
        if uses and uses.group(1) not in ("actions", "github"):
            if not re.fullmatch(r"[0-9a-f]{40}", uses.group(3)):
                unpinned.append((number, f"{uses.group(1)}/{uses.group(2)}@{uses.group(3)}"))
    if unpinned:
        names = sorted({name for _, name in unpinned})
        yield _finding(
            "R8-PIN", file, unpinned[0][0], ", ".join(names), Severity.LOW, Confidence.HIGH,
            f"{len(names)} third-party action(s) referenced by a movable tag or branch",
            "Pin each to a full commit hash and let Dependabot or Renovate update it.",
        )  # fmt: skip


# -- R9 ----------------------------------------------------------------------

_OFF = r"['\"]?(false|0)['\"]?\s*$"
_ON = r"['\"]?(true|1)['\"]?\s*$"
_POLICY: list[tuple[re.Pattern[str], Severity, str]] = [
    (re.compile(p, re.IGNORECASE), severity, message)
    for p, severity, message in (
        (rf"^\s*(dangerously-?allow-?all-?builds)\s*[:=]\s*{_ON}", Severity.MEDIUM,
         "every dependency may run build scripts"),
        (rf"^\s*(strict-ssl|enableStrictSsl)\s*[:=]\s*{_OFF}", Severity.HIGH,
         "TLS certificates are not verified, so downloads can be replaced in transit"),
        (r"^\s*((?:@[\w.-]+:)?registry|npmRegistryServer)\s*[:=]\s*['\"]?http://(?!localhost|127\.)", Severity.HIGH,
         "packages are fetched over an unencrypted connection"),
        (r"^\s*(unsafeHttpWhitelist)\s*:", Severity.MEDIUM, "some hosts may be contacted without encryption"),
        (r"^\s*(checksumBehavior)\s*:\s*['\"]?(ignore|update)", Severity.MEDIUM,
         "package checksums are not enforced"),
        (rf"^\s*(minimumReleaseAge|minimum-release-age|npmMinimalAgeGate)\s*[:=]\s*{_OFF}", Severity.LOW,
         "brand-new releases install at once, before anyone can spot a compromised one"),
        (rf"^\s*(blockExoticSubdeps|block-exotic-subdeps)\s*[:=]\s*{_OFF}", Severity.LOW,
         "dependencies may pull their own dependencies from git or plain URLs"),
        (rf"^\s*(strictDepBuilds|strict-dep-builds)\s*[:=]\s*{_OFF}", Severity.LOW,
         "unapproved build scripts only produce a warning"),
        (r"^\s*(allow-git|allow-remote)\s*=\s*['\"]?all", Severity.LOW,
         "dependencies may come from git repositories or plain URLs"),
    )
]  # fmt: skip
_TOKEN_RE = re.compile(r"(_authToken|_password|_auth|npmAuthToken)\s*[:=]\s*['\"]?([^\s'\"]+)")


def _policy(file: RepoFile) -> Iterator[Finding]:
    for number, line in enumerate(file.text.splitlines(), start=1):
        if line.lstrip().startswith(("#", ";")):
            continue
        for pattern, severity, message in _POLICY:
            m = pattern.match(line)
            if m:
                yield _finding(
                    "R9-POLICY", file, number, line.strip(), severity, Confidence.HIGH,
                    f"{m.group(1)}: {message}", "Remove this setting to restore the safe default.",
                )  # fmt: skip
        token = _TOKEN_RE.search(line)
        if token and not token.group(2).startswith(("$", "<", "{", "%")):
            # Never copy the secret into a report.
            yield _finding(
                "R9-TOKEN", file, number, f"{token.group(1)}=[redacted]", Severity.HIGH, Confidence.HIGH,
                "a registry credential is committed to the repository",
                "Revoke it now, then read it from an environment variable instead.",
            )  # fmt: skip
