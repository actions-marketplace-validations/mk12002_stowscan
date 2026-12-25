"""Engine: discover files -> ecosystem parsers -> rules -> risk -> Report.

The walker never follows symlinks and opens nothing but the manifests,
lockfiles and configuration files it recognizes. No network access, ever.

The scanned project is not trusted to say what should be scanned. Its
.gitignore and any stowscan.toml inside it are ignored unless the person
running the scan opts in, because both are places a malicious pull request
could use to hide.
"""

from __future__ import annotations

import fnmatch
import logging
import os
import re
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

import stowscan
from stowscan.core.corpus import Corpus
from stowscan.core.intel import Intel, load_intel
from stowscan.core.models import PackageRef, Priority, Report, ScanContext
from stowscan.core.risk import apply_risk_model

# Library logger. The library never configures handlers; that is the
# application's job (see cli._configure_logging).
logger = logging.getLogger(__name__)

# Vendored/build trees that would drown the scan in third-party manifests.
DEFAULT_EXCLUDED_DIRS = {
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    "venv",
    "env",
    "__pycache__",
    "__pypackages__",
    "site-packages",
}

# Dot-directories are skipped, except those whose contents can run code when a
# project is opened, installed or built.
_REPO_DIRS = {
    ".claude",
    ".codex",
    ".cursor",
    ".devcontainer",
    ".gemini",
    ".github",
    ".husky",
    ".vscode",
}

# Installed dependency trees: not searched for manifests, but handed to the
# ecosystem parsers, which look only at code that runs by itself.
_INSTALLED_DIRS = {"node_modules", ".venv", "venv", "env", "__pypackages__", "site-packages"}
_TEST_FOLDERS = {"test", "tests", "__tests__", "testdata", "spec"}

_INTERESTING_NAMES = {
    # npm
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    # pypi
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "Pipfile",
    "Pipfile.lock",
    # go
    "go.mod",
    "go.sum",
    # cargo
    "Cargo.toml",
    "Cargo.lock",
    # repo: install policy and files that run by themselves
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    "pnpm-workspace.yaml",
    "pip.conf",
    "pip.ini",
    ".envrc",
    ".mcp.json",
    ".devcontainer.json",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
}
_REQUIREMENTS_RE = re.compile(r"^(?:[\w.-]*requirements[\w.-]*|constraints[\w.-]*)\.(?:txt|in)$", re.I)
_PYLOCK_RE = re.compile(r"^pylock(?:\.[\w-]+)?\.toml$")

# Ecosystems we can see but cannot read. Saying so beats a silent 100.
_UNSUPPORTED = {
    "Gemfile.lock": "RubyGems",
    "Gemfile": "RubyGems",
    "composer.lock": "Composer (PHP)",
    "composer.json": "Composer (PHP)",
    "pom.xml": "Maven",
    "build.gradle": "Gradle",
    "build.gradle.kts": "Gradle",
    "packages.lock.json": "NuGet",
    "Package.resolved": "Swift",
    "pubspec.lock": "Dart",
    "mix.lock": "Hex (Elixir)",
    ".pnp.cjs": "Yarn Plug'n'Play archives",
}

_MAX_NAMED = 10  # packages listed in a note before "and N more"
MAX_FILES_WALKED = 200_000  # hard stop against pathological trees

# Bounds on how much of a scanned .gitignore is consumed when honoring one.
_MAX_GITIGNORE_BYTES = 1_000_000
_MAX_GITIGNORE_PATTERNS = 5_000
_MAX_GITIGNORE_PATTERN_LEN = 256


@dataclass
class Discovery:
    """What the walker found. `files` is all a parser may read directly."""

    files: list[Path] = field(default_factory=list)
    installed_dirs: list[Path] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)


def _load_gitignore_patterns(root: Path) -> list[str]:
    """Conservative .gitignore subset: plain names, trailing-slash directory
    patterns and fnmatch globs. No negation, no anchoring (documented)."""
    patterns: list[str] = []
    try:
        path = root / ".gitignore"
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_GITIGNORE_BYTES:
            return patterns
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return patterns
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!")) or len(line) > _MAX_GITIGNORE_PATTERN_LEN:
            continue
        patterns.append(line.rstrip("/"))
        if len(patterns) >= _MAX_GITIGNORE_PATTERNS:
            break
    return patterns


def _is_interesting(name: str, rel_dir: str) -> bool:
    if name in _INTERESTING_NAMES or _REQUIREMENTS_RE.match(name) or _PYLOCK_RE.match(name):
        return True
    parts = rel_dir.split("/")
    if any(p in _REPO_DIRS for p in parts):
        return True  # the repo parser picks out the files it understands
    return parts[-1] == "requirements" and name.endswith((".txt", ".in"))


def discover(
    root: Path,
    exclude: tuple[str, ...] = (),
    respect_gitignore: bool = False,
) -> Discovery:
    """Find the files worth parsing under `root`, sorted."""
    found = Discovery()
    exclude = tuple(p.replace("\\", "/").removeprefix("./").rstrip("/") for p in exclude)
    ignored = _load_gitignore_patterns(root) if respect_gitignore else []
    unsupported: dict[str, str] = {}
    walked = 0

    def skip(name: str, rel_path: str) -> bool:
        return any(fnmatch.fnmatch(name, p) for p in ignored) or any(
            fnmatch.fnmatch(rel_path, p) or fnmatch.fnmatch(name, p)
            for p in exclude
        )

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        rel_dir = here.relative_to(root).as_posix()
        prefix = "" if rel_dir == "." else f"{rel_dir}/"
        walked += len(filenames)
        if walked > MAX_FILES_WALKED:
            found.gaps.append(f"stopped after {MAX_FILES_WALKED} files; the rest was not read")
            break
        keep = []
        for d in sorted(dirnames):
            if skip(d, prefix + d):
                continue
            if d in _INSTALLED_DIRS and not (here / d).is_symlink():
                found.installed_dirs.append(here / d)
            if d in DEFAULT_EXCLUDED_DIRS or (d.startswith(".") and d not in _REPO_DIRS):
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            if skip(name, prefix + name):
                continue
            if name in _UNSUPPORTED:
                unsupported.setdefault(_UNSUPPORTED[name], prefix + name)
            elif _is_interesting(name, rel_dir):
                found.files.append(here / name)
    for label, path in sorted(unsupported.items()):
        found.gaps.append(f"{label} dependencies are not supported yet ({path})")
    found.files.sort()
    return found


def walk_project(root: Path, warnings: list[str]) -> list[Path]:
    """Interesting files under root. Kept for library callers; see discover()."""
    found = discover(root)
    warnings.extend(found.gaps)
    return found.files


def collect(
    root: Path,
    found: Discovery,
    ecosystems: list[str],
    scan_installed: bool = True,
) -> list[ScanContext]:
    """Run the parsers. Shared by `scan` and the lockfile diff."""
    from stowscan.ecosystems import ALL_ECOSYSTEMS

    contexts = []
    for eco_name in sorted(set(ecosystems)):
        ctx = ALL_ECOSYSTEMS[eco_name]().scan(
            root, found.files, found.installed_dirs if scan_installed else []
        )
        if ctx.manifest_paths or ctx.lockfile_paths or ctx.installed or ctx.repo_files:
            contexts.append(ctx)
        else:
            logger.debug("%s: nothing to scan", eco_name)
    return contexts


def _in_test_folder(package: PackageRef) -> bool:
    folders = package.declared_in.lower().split("/")[:-1]
    return any(f in _TEST_FOLDERS or "fixture" in f for f in folders)


def _inventory(ctx: ScanContext) -> list[PackageRef]:
    """Packages with the exact version where one is known. A declared range is
    no version, so it is dropped, and the entry too if something exact exists."""
    exact = [*(lp.ref for lp in ctx.locked), *ctx.installed]
    known = {ref.normalized for ref in exact}
    return exact + [replace(ref, version="") for ref in ctx.declared if ref.normalized not in known]


def is_ignored(rule_id: str, ignore_rules: tuple[str, ...]) -> bool:
    """'R4-HASH' names one rule and 'R4' its whole family."""
    return any(rule_id == r.upper() or rule_id.startswith(f"{r.upper()}-") for r in ignore_rules)


def scan(
    root: str | Path,
    corpus: Corpus,
    ecosystems: list[str] | None = None,
    generated_at: str | None = None,
    *,
    intel: Intel | None = None,
    exclude: tuple[str, ...] = (),
    respect_gitignore: bool = False,
    scan_installed: bool = True,
    ignore_rules: tuple[str, ...] = (),
) -> Report:
    """Run a full scan of `root` and return a finalized Report."""
    # Imported here (not at module top) to keep `core` import-time free of
    # upper layers; the engine is the one core module allowed to orchestrate.
    from stowscan.ecosystems import ALL_ECOSYSTEMS
    from stowscan.rules import ALL_RULES, malware

    root_path = Path(root)
    report = Report(
        tool_version=stowscan.__version__,
        target=str(root_path),
        generated_at=generated_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    if not root_path.is_dir():
        report.warnings.append(f"scan target {root_path} is not a directory")
        logger.warning("scan target %s is not a directory", root_path)
        report.finalize()
        return report

    selected = []
    for name in ecosystems or sorted(ALL_ECOSYSTEMS):
        if name in ALL_ECOSYSTEMS:
            selected.append(name)
        else:
            report.warnings.append(f"unknown ecosystem requested: {name}")
            logger.warning("unknown ecosystem requested: %s", name)

    logger.info("scanning %s", root_path)
    found = discover(root_path, exclude, respect_gitignore)
    logger.debug("discovered %d file(s) to parse", len(found.files))
    report.gaps.extend(found.gaps)

    intel = load_intel() if intel is None else intel
    report.warnings.extend(intel.warnings)
    stats = {"declared": 0, "locked": 0, "installed": 0, "scripts": 0}

    readable, seen, approvals = 0, 0, []
    for ctx in collect(root_path, found, selected, scan_installed):
        paths = {*ctx.manifest_paths, *ctx.lockfile_paths}
        seen += len(paths)
        readable += len(paths - ctx.unread) + len(ctx.installed)
        approvals += ctx.approvals
        report.ecosystems_scanned.append(ctx.ecosystem)
        report.warnings.extend(ctx.warnings)
        report.gaps.extend(ctx.gaps)
        before = len(report.findings)
        report.findings.extend(ctx.findings)  # parser-level findings (R0)
        for rule in ALL_RULES:
            report.findings.extend(rule(ctx, corpus))
        report.findings.extend(malware.run(ctx, corpus, intel))
        report.packages.extend(_inventory(ctx))
        stats["declared"] += len(ctx.declared)
        stats["locked"] += len(ctx.locked)
        stats["installed"] += len(ctx.installed)
        stats["scripts"] += sum(s.trigger != "import" for s in ctx.install_scripts)
        logger.info(
            "%s: %d manifest(s), %d lockfile(s), %d finding(s)",
            ctx.ecosystem,
            len(ctx.manifest_paths),
            len(ctx.lockfile_paths),
            len(report.findings) - before,
        )

    report.nothing_read = seen > 0 and readable == 0
    if approvals:
        names = sorted({f"{a.name} ({a.version or 'any version'})" for a in approvals})
        more = f" and {len(names) - _MAX_NAMED} more" if len(names) > _MAX_NAMED else ""
        report.warnings.append(
            f"{len(names)} package(s) may run install scripts: {', '.join(names[:_MAX_NAMED])}{more}"
        )

    if ignore_rules:
        kept = [f for f in report.findings if not is_ignored(f.rule_id, ignore_rules)]
        dropped = len(report.findings) - len(kept)
        if dropped:
            report.warnings.append(
                f"{dropped} finding(s) ignored by rule: {', '.join(sorted(ignore_rules))}"
            )
        report.findings = kept

    report.stats = stats
    apply_risk_model(report)
    in_tests = sum(1 for a in report.assessments if a.priority < Priority.P3 and _in_test_folder(a.package))
    if in_tests:
        report.warnings.append(
            f"{in_tests} package(s) with findings are declared in test or fixture folders; "
            "if those are samples, leave them out with --exclude"
        )
    report.finalize()
    logger.info(
        "scan complete: score %d/100, %d finding(s) across %s",
        report.project_score,
        len(report.findings),
        ", ".join(report.ecosystems_scanned) or "no ecosystems",
    )
    return report
