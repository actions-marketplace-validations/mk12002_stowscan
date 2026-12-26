"""Core data model for Stowscan.

Everything in this module is a plain, typed, dependency-free dataclass or enum.
`core` depends on nothing else inside the package; every other layer depends
on `core`. Stable sort keys live here so that every emitter is deterministic
by construction.
"""

from __future__ import annotations

import enum
import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


class Severity(enum.IntEnum):
    """Base severity of a single finding. Ordered so max() works."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # stable serialized form
        return self.name


class Confidence(enum.IntEnum):
    """How sure the rule is that the signal is what it looks like.

    Heuristics are probabilistic; confidence is first-class and surfaced in
    every output format. Ordered so max() works.
    """

    LOW = 0
    MEDIUM = 1
    HIGH = 2

    def __str__(self) -> str:
        return self.name


class Priority(enum.IntEnum):
    """Action priority derived from severity + confidence + corroboration.

    P0 blocks a merge; P3 is informational. Lower value = more urgent,
    matching the conventional reading of "P0".
    """

    P0 = 0
    P1 = 1
    P2 = 2
    P3 = 3

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class PackageRef:
    """A dependency as declared and/or resolved in a project."""

    name: str  # original name, preserved for display
    normalized: str  # comparison form (see corpus.normalize_name)
    ecosystem: str  # "npm" | "pypi" | "go" | "cargo" | "repo"
    version: str = ""  # declared range or locked version ("" if unknown)
    declared_in: str = ""  # manifest path relative to scan root
    resolved_from: str = ""  # registry URL from the lockfile, if any
    source: str = ""  # "" = a registry; "git" or "url" = fetched directly
    alias: str = ""  # the name the project uses, when it differs from `name`

    def sort_key(self) -> tuple[str, str]:
        return (self.ecosystem, self.normalized)


@dataclass(frozen=True)
class Evidence:
    """Where a finding was matched. Every finding is traceable to a real
    file:line or manifest entry — no vibes-based findings."""

    file_path: str  # relative to scan root
    line: int  # 1-based; 0 means "whole file / manifest entry"
    snippet: str  # matched text, truncated; inert by construction


@dataclass(frozen=True)
class Finding:
    rule_id: str  # e.g. "R1", "R3-B1"
    package: PackageRef
    evidence: Evidence
    confidence: Confidence
    severity: Severity
    message: str
    remediation: str
    content_hash: str = ""  # digest of what was judged (script text, URL, hash)

    def sort_key(self) -> tuple:
        return (
            self.package.ecosystem,
            self.package.normalized,
            self.rule_id,
            self.evidence.file_path,
            self.evidence.line,
            self.message,
        )

    def identity(self) -> str:
        """Where a finding is: rule + package + file. Survives edits to the
        flagged content, so code-scanning alerts keep their history."""
        return _digest(
            self.rule_id,
            self.package.ecosystem,
            self.package.normalized,
            self.evidence.file_path,
        )

    def fingerprint(self) -> str:
        """Identity plus the content that was judged. Baselines use this: a
        reviewer accepted one specific script, not whatever replaces it later.
        Line numbers and message wording are left out so that reformatting a
        manifest does not churn it."""
        if not self.content_hash:
            return self.identity()
        return _digest(self.identity(), self.content_hash)


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


def url_host(url: str) -> str:
    """Lower-case host of a URL from an untrusted file, '' if it has none.

    urlparse raises on some malformed input. Such a URL gets a host no registry
    has, so it is reported as odd instead of crashing the scan or passing."""
    try:
        return (urlparse(re.sub(r"^(registry|sparse|git)\+", "", url)).hostname or "").lower()
    except ValueError:
        return "malformed-url"


def content_digest(text: str) -> str:
    """Digest for `Finding.content_hash`. Line endings are normalized so a
    checkout on Windows matches one on Linux."""
    return _digest(text.replace("\r\n", "\n"))


@dataclass(frozen=True)
class RiskAssessment:
    """Per-package aggregate produced by core.risk.assess()."""

    package: PackageRef
    priority: Priority
    max_severity: Severity
    max_confidence: Confidence
    corroborating_rules: int  # distinct rule ids that fired on this package
    escalations: tuple[str, ...]  # names of combination escalations applied
    justification: str

    def sort_key(self) -> tuple:
        return (
            int(self.priority),
            self.package.ecosystem,
            self.package.normalized,
        )


@dataclass(frozen=True)
class InstallScript:
    """A piece of code that executes at install time: an npm lifecycle hook
    (and the JS files it invokes), a setup.py body, or a build.rs."""

    ecosystem: str
    package: PackageRef  # the package whose install would run this script
    file_path: str  # relative to scan root
    source: str  # full text (size-capped by the parser)
    language: str  # "js" | "shell" | "python" | "rust"
    origin: str  # e.g. "postinstall", "setup.py", "build.rs"
    line_offset: int = 0  # 0 for whole files; >0 when source is an
    # embedded snippet starting at that 1-based manifest line
    trigger: str = "install"  # "install" | "import" | "startup" | "repo-open"
    full_size: int = 0  # bytes on disk, when `source` was truncated
    imported: bool = False  # reached through an import rather than run by the hook


@dataclass(frozen=True)
class LockedFile:
    """One downloadable file of a locked package (a wheel or source archive)."""

    name: str  # file name
    url: str = ""  # where it comes from, if the lockfile says so
    hashed: bool = False


@dataclass(frozen=True)
class LockedPackage:
    """A package entry as pinned in a lockfile."""

    ref: PackageRef
    integrity: str = ""  # e.g. "sha512-...", "sha1-...", go.sum/cargo hash
    registry_url: str = ""  # resolved/source URL
    lockfile_path: str = ""  # relative to scan root
    line: int = 0  # best-effort location in the lockfile
    depth: int = 0  # nesting depth for npm lock v2/v3 paths
    has_install_script: bool = False  # the lockfile says it runs code on install
    outside: tuple[str, ...] = ()  # its own dependencies that skip the registry
    files: tuple[LockedFile, ...] = ()  # the exact files to download, where listed


@dataclass(frozen=True)
class PackageIndex:
    """A package index a project configures (pip --extra-index-url and kin)."""

    url: str
    kind: str  # "index" | "extra-index" | "find-links" | "trusted-host"
    file_path: str
    line: int = 0


@dataclass(frozen=True)
class RepoFile:
    """A configuration file that can run code or weaken install policy."""

    path: str  # relative to scan root, POSIX separators
    text: str


@dataclass
class ScanContext:
    """Everything one ecosystem parsed out of one project tree.

    This is the sole input to every rule module, so rules depend only on
    `core` (+ the corpus passed alongside), never on parser internals.
    """

    ecosystem: str
    root: str
    declared: list[PackageRef] = field(default_factory=list)
    locked: list[LockedPackage] = field(default_factory=list)
    install_scripts: list[InstallScript] = field(default_factory=list)
    installed: list[PackageRef] = field(default_factory=list)  # found on disk
    # (package, its dependencies that skip the registry, manifest path)
    outside: list[tuple[PackageRef, tuple[str, ...], str]] = field(default_factory=list)
    indexes: list[PackageIndex] = field(default_factory=list)
    repo_files: list[RepoFile] = field(default_factory=list)
    # (folder, normalized name) of packages a lockfile leaves out or overrides on
    # purpose: build tools, local packages, resolutions.
    unlocked: set[tuple[str, str]] = field(default_factory=set)
    manifest_paths: list[str] = field(default_factory=list)
    lockfile_paths: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)  # what could not be analyzed
    approvals: list[ScriptApproval] = field(default_factory=list)
    unread: set[str] = field(default_factory=set)  # files that gave nothing at all
    findings: list[Finding] = field(default_factory=list)  # parser-level
    # findings (e.g. malformed manifest -> LOW), merged by the engine


@dataclass(frozen=True)
class ScriptApproval:
    """The project lets this dependency run its install script."""

    name: str
    version: str  # "" for any version
    path: str
    line: int


@dataclass(frozen=True)
class PackageChange:
    """A locked package that differs between two states of a project."""

    ecosystem: str
    name: str
    before: str  # version(s), or "" if the package was not there
    after: str  # version(s), or "" if it is gone
    host: str = ""  # where the lockfile downloads it from, if it says so

    @property
    def kind(self) -> str:
        return "added" if not self.before else "removed" if not self.after else "changed"


@dataclass(frozen=True)
class AiNote:
    """What a language model said about one package. Advice, never a verdict."""

    package: str
    verdict: str
    what: str
    why: str
    next_step: str


@dataclass(frozen=True)
class AiReview:
    provider: str
    model: str
    notes: list[AiNote]


@dataclass
class Report:
    """The complete scan result. Ordering is applied once, here, so every
    emitter inherits determinism."""

    tool_version: str
    target: str
    generated_at: str  # single ISO-8601 timestamp; the ONLY nondeterminism
    ecosystems_scanned: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    assessments: list[RiskAssessment] = field(default_factory=list)
    project_score: int = 100
    score_formula: str = ""
    warnings: list[str] = field(default_factory=list)  # skipped/malformed files
    gaps: list[str] = field(default_factory=list)  # what the scan could not see
    nothing_read: bool = False  # files were found, and none of them could be read
    stats: dict[str, int] = field(default_factory=dict)
    packages: list[PackageRef] = field(default_factory=list)  # everything seen, for the inventory
    changes: list[PackageChange] | None = None  # set by `stowscan diff` only
    ai_review: AiReview | None = None  # set by `--ai` only

    @property
    def coverage(self) -> str:
        """"complete", "partial", or "none". A score only means something next
        to this: 100 with coverage "none" is an unread project, not a clean one."""
        if not self.ecosystems_scanned or self.nothing_read:
            return "none"
        return "partial" if self.gaps else "complete"

    @property
    def why_not_analyzed(self) -> str:
        """For coverage "none": what went wrong, in words."""
        if self.nothing_read:
            return "the files that were found could not be read"
        return "no supported manifest, lockfile or configuration found"

    def finalize(self) -> None:
        """Sort everything by stable keys. Call before emitting."""
        self.ecosystems_scanned = sorted(set(self.ecosystems_scanned))
        self.warnings = sorted(set(self.warnings))
        self.gaps = sorted(set(self.gaps))
        assessment_priority = {
            a.package.sort_key(): int(a.priority) for a in self.assessments
        }
        # Findings ordered by (priority of their package, then stable key).
        self.findings.sort(
            key=lambda f: (
                assessment_priority.get(f.package.sort_key(), 99),
                f.sort_key(),
            )
        )
        self.assessments.sort(key=lambda a: a.sort_key())

    def priority_counts(self) -> dict[str, int]:
        counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
        for a in self.assessments:
            counts[str(a.priority)] += 1
        return counts

    def findings_at_or_above(self, threshold: Priority) -> int:
        return sum(1 for a in self.assessments if a.priority <= threshold)
