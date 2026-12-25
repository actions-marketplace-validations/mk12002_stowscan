"""Ecosystem ABC. Parsers turn one project directory into a ScanContext.

Parser hardening stance (see THREAT_MODEL.md): every input file is untrusted.
Parsers never execute anything, cap file sizes, and degrade gracefully —
a malformed manifest is itself worth a LOW finding, never a crash.
"""

from __future__ import annotations

import logging
import os
import re
import stat
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from pathlib import Path

from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    PackageRef,
    ScanContext,
    Severity,
)

logger = logging.getLogger(__name__)

# Files larger than this are skipped with a warning (defense against
# pathological inputs; legitimate manifests are far smaller).
MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB
# Install scripts larger than this are truncated for analysis.
MAX_SCRIPT_BYTES = 1 * 1024 * 1024  # 1 MiB


def resolve_within_root(candidate: Path, ctx: ScanContext) -> Path | None:
    """Resolve `candidate` and return it only if it stays inside the scan root.

    This is the core parser-hardening primitive: it defeats path traversal
    (`../../etc/passwd`) and symlink escape (a manifest that is a symlink to a
    file outside the tree). Returns None when the path escapes — the caller
    must then skip the file. Both `candidate` and the root are fully resolved,
    so a scan root that is itself a symlink (e.g. macOS /tmp) still matches.
    """
    try:
        resolved = candidate.resolve()
        root = Path(ctx.root).resolve()
    except (OSError, ValueError, RuntimeError):  # a null byte, or links in a loop
        return None
    if resolved == root or root in resolved.parents:
        return resolved
    return None


def is_file(path: Path) -> bool:
    """`Path.is_file` for a name that came out of a scanned file: never raises."""
    try:
        return path.is_file()
    except (OSError, ValueError):  # longer than the file system allows, for one
        return False


def read_text_capped(path: Path, ctx: ScanContext) -> str | None:
    """Read a file defensively: confine to the scan root, cap size, decode
    tolerantly, warn-and-continue. Never reads a path that resolves outside
    the scanned tree — that is the arbitrary-file-read guard."""
    safe = resolve_within_root(path, ctx)
    if safe is None:
        ctx.warnings.append(
            f"skipped {rel(path, ctx)}: path resolves outside the scan root "
            "(symlink or traversal) — refusing to read"
        )
        ctx.unread.add(rel(path, ctx))
        ctx.gaps.append(f"{rel(path, ctx)} points outside the project and was not read")
        # A path escaping the root is a potential attack signal, not routine —
        # surface it at WARNING so `-v` and log aggregators catch it live.
        logger.warning("refused read outside scan root: %s", rel(path, ctx))
        return None
    try:
        info = safe.stat()
        if not stat.S_ISREG(info.st_mode):  # reading a pipe or device can block forever
            raise OSError("not a regular file")
        size = info.st_size
        if size > MAX_FILE_BYTES:
            ctx.warnings.append(
                f"skipped {rel(path, ctx)}: {size} bytes exceeds the "
                f"{MAX_FILE_BYTES}-byte cap"
            )
            ctx.unread.add(rel(path, ctx))
            ctx.gaps.append(f"{rel(path, ctx)} is too large and was not read")
            logger.debug("skipped oversized file %s (%d bytes)", rel(path, ctx), size)
            return None
        data = safe.read_bytes()
    except OSError as exc:
        ctx.warnings.append(f"skipped {rel(path, ctx)}: unreadable ({exc.__class__.__name__})")
        # Windows Defender refuses to open files it recognizes (ERROR_VIRUS_INFECTED).
        blocked = getattr(exc, "winerror", None) in (225, 226)
        why = " because your antivirus blocked it, which is a strong warning in itself" if blocked else ""
        ctx.unread.add(rel(path, ctx))
        ctx.gaps.append(f"{rel(path, ctx)} could not be read{why}")
        logger.debug("unreadable file %s: %s", rel(path, ctx), exc.__class__.__name__)
        return None
    # utf-8-sig strips a leading BOM if present (common from Windows editors)
    # and is otherwise identical to utf-8; errors='replace' keeps malformed
    # bytes from crashing the scan.
    return data.decode("utf-8-sig", errors="replace")


def rel(path: Path, ctx: ScanContext) -> str:
    """Path relative to the scan root, POSIX separators for determinism."""
    try:
        return path.resolve().relative_to(Path(ctx.root).resolve()).as_posix()
    except (OSError, ValueError, RuntimeError):
        return path.as_posix()


def malformed_finding(ctx: ScanContext, path: Path, detail: str, *, partly: bool = False) -> Finding:
    """A malformed manifest/lockfile is a LOW finding, not a crash: tampering
    sometimes looks like corruption, and silent skips hide it. `partly` means
    that the rest of the file was read."""
    file_path = rel(path, ctx)
    if not partly:
        ctx.unread.add(file_path)
    ctx.gaps.append(f"{file_path} did not fully parse")
    pkg = PackageRef(
        name=f"<manifest:{path.name}>",
        normalized=f"<manifest:{path.name}>",
        ecosystem=ctx.ecosystem,
        declared_in=file_path,
    )
    return Finding(
        rule_id="R0",
        package=pkg,
        evidence=Evidence(file_path=file_path, line=0, snippet=detail[:200]),
        confidence=Confidence.LOW,
        severity=Severity.LOW,
        message=f"malformed {path.name}: {detail}",
        remediation=(
            f"Inspect {file_path}; a manifest that does not parse cannot be "
            "fully analyzed, and corruption is occasionally deliberate."
        ),
    )


class Ecosystem(ABC):
    """One package ecosystem (npm, pypi, go, cargo)."""

    name: str = ""
    manifest_names: tuple[str, ...] = ()

    @abstractmethod
    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        """Return manifest paths for this ecosystem from the candidate files
        the engine walked (already filtered for excludes)."""

    @abstractmethod
    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        """Parse one manifest into ctx.declared (and queue install scripts)."""

    @abstractmethod
    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        """Parse one lockfile into ctx.locked."""

    @abstractmethod
    def iter_install_scripts(self, ctx: ScanContext) -> None:
        """Populate ctx.install_scripts from what parse_manifest queued."""

    def scan(
        self, root: Path, files: list[Path], installed_dirs: Sequence[Path] = ()
    ) -> ScanContext:
        ctx = ScanContext(ecosystem=self.name, root=str(root))
        for m in sorted(self.discover(root, files)):
            ctx.manifest_paths.append(rel(m, ctx))
            self._guarded(self.parse_manifest, m, ctx)
        for lf in sorted(self.discover_lockfiles(root, files)):
            ctx.lockfile_paths.append(rel(lf, ctx))
            self._guarded(self.parse_lockfile, lf, ctx)
        self.iter_install_scripts(ctx)
        self.scan_installed(sorted(installed_dirs), ctx)
        return ctx

    @staticmethod
    def _guarded(parse: Callable[[Path, ScanContext], None], path: Path, ctx: ScanContext) -> None:
        """Safety net. Parsers handle bad input themselves, but a value of a
        type nobody expected must cost one file, never the whole scan."""
        try:
            parse(path, ctx)
        except (ArithmeticError, AttributeError, LookupError, RecursionError, TypeError, ValueError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, f"unexpected content ({exc.__class__.__name__})"))

    def scan_installed(self, dirs: Sequence[Path], ctx: ScanContext) -> None:  # noqa: B027
        """Inspect dependency trees already on disk, if this ecosystem keeps
        them inside the project. Only code that runs by itself is read."""

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return []


def first_lines(text: str, pattern: re.Pattern[str]) -> dict[str, int]:
    """Map the first group of every match to the line it first appears on, so
    a parser can look lines up instead of searching the file per package."""
    lines: dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        m = pattern.match(line)
        if m:
            lines.setdefault(m.group(1), number)
    return lines


def is_link(entry: os.DirEntry[str]) -> bool:
    """Symlink, or on Windows a junction (which is_symlink does not report)."""
    if entry.is_symlink():
        return True
    attributes = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
    return bool(attributes & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
