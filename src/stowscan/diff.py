"""`stowscan diff`: what a change does to the supply chain.

A lockfile diff is thousands of lines nobody reads, and it is where an
injected package hides. This compares two states of a project and reports the
packages that changed, the ones that changed in a way a normal upgrade does
not, and any finding that the old state did not have.

The old state is read from git objects into a temporary folder. Nothing is
checked out, and no hook, filter or attribute from the repository takes part.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from stowscan.core.corpus import Corpus
from stowscan.core.engine import _is_interesting, collect, discover, is_ignored, scan
from stowscan.core.intel import Intel
from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    LockedPackage,
    PackageChange,
    PackageRef,
    Report,
    Severity,
    url_host,
)
from stowscan.core.risk import apply_risk_model

CATALOG = [
    {
        "id": "D-HASH",
        "name": "Contents changed, version did not",
        "description": "A locked package kept its version but its integrity hash is different. Registries do not allow that; a tampered lockfile does.",
        "fp_note": "Switching registries can rebuild archives. Reported by `stowscan diff` only.",
    },
    {
        "id": "D-SCRIPT",
        "name": "New install script",
        "description": "A package that did not run code at install now does, or a newly added one does. Worms spread by publishing a patch release with an added preinstall hook.",
        "fp_note": "Native packages gain install scripts legitimately. Needs a lockfile that records them (npm, and pnpm before version 9).",
    },
    {
        "id": "D-SOURCE",
        "name": "Download location moved",
        "description": "An existing package now downloads from a different host.",
        "fp_note": "Expected once, when a team adopts a mirror.",
    },
]

_SCRIPT_SUFFIXES = {".js", ".cjs", ".mjs", ".ts", ".mts", ".sh", ".ps1", ".py", ".rs", ".gyp"}
_MAX_BLOB = 20 * 1024 * 1024
_MAX_TOTAL = 500 * 1024 * 1024
_MAX_FILES = 50_000


class DiffError(RuntimeError):
    """The comparison could not be made."""


# -- reading a commit ---------------------------------------------------------


def _git(root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    command = ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "-C", str(root), *args]
    # The repository's own .git/config is hostile too. If an object is missing, git
    # would fetch it using an ssh command or transport that config chooses, which is
    # code execution. Both settings stop that; older git knows only the second.
    env = {
        **os.environ,
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "none",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }
    try:
        done = subprocess.run(command, input=stdin, capture_output=True, env=env, check=False)
    except OSError as exc:
        raise DiffError(f"cannot run git: {exc}") from exc
    if done.returncode != 0:
        detail = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise DiffError(detail[0] if detail else "git failed")
    return done.stdout


def _safe_path(path: str) -> bool:
    """A crafted tree can hold names that would write outside the target."""
    parts = path.split("/")
    return (
        not any(p in ("", ".", "..") or p.lower() == ".git" for p in parts)
        and not re.search(r'[\\:*?"<>|\x00-\x1f]', path)
        and not PurePosixPath(path).is_absolute()
    )


def _wanted(path: str) -> bool:
    folder, _, name = path.rpartition("/")
    if "node_modules" in path.split("/"):
        return False
    return _is_interesting(name, folder or ".") or PurePosixPath(name).suffix in _SCRIPT_SUFFIXES


def export_commit(root: Path, ref: str, target: Path) -> None:
    """Write the files a scan would read at `ref` into `target`."""
    if ref.startswith("-") or not ref.strip():
        raise DiffError(f"not a commit: {ref!r}")
    try:
        commit = _git(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    except DiffError as exc:
        raise DiffError(
            f"cannot find commit {ref!r} in {root} (in CI, fetch the full history first): {exc}"
        ) from exc
    listing = _git(root, "ls-tree", "-r", "-z", "-l", commit, "--", ".")
    wanted: list[tuple[str, str]] = []
    total = 0
    for record in listing.split(b"\0"):
        meta, tab, raw_path = record.partition(b"\t")
        if not tab:
            continue
        mode, kind, oid, size = meta.decode().split()
        path = raw_path.decode("utf-8", "replace")
        if kind != "blob" or mode == "120000" or not _safe_path(path) or not _wanted(path):
            continue
        if not size.isdigit():
            raise DiffError(f"git has no copy of {path} at {ref}; fetch the full history first")
        length = int(size)
        if length > _MAX_BLOB:
            continue
        total += length
        wanted.append((oid, path))
        if total > _MAX_TOTAL or len(wanted) > _MAX_FILES:
            raise DiffError("the project is too large to compare; point stowscan at a subfolder")
    if not wanted:
        return
    output = _git(root, "cat-file", "--batch", stdin="".join(f"{oid}\n" for oid, _ in wanted).encode())
    position = 0
    for _, path in wanted:
        end = output.index(b"\n", position)
        length = int(output[position:end].split()[2])
        destination = target / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(output[end + 1 : end + 1 + length])
        position = end + 1 + length + 1


# -- comparing ----------------------------------------------------------------

Locked = dict[tuple[str, str], list[LockedPackage]]


def _locked(root: Path, ecosystems: list[str], exclude: tuple[str, ...]) -> Locked:
    packages: Locked = defaultdict(list)
    for ctx in collect(root, discover(root, exclude), ecosystems, scan_installed=False):
        for lp in ctx.locked:
            packages[(ctx.ecosystem, lp.ref.normalized)].append(lp)
    return packages


def _host(lp: LockedPackage) -> str:
    return url_host(lp.registry_url)


def _algorithm(integrity: str) -> str:
    return re.split(r"[-:/]", integrity, maxsplit=1)[0]


def _finding(
    rule: str, lp: LockedPackage, severity: Severity, confidence: Confidence, message: str, fix: str
) -> Finding:
    return Finding(
        rule_id=rule,
        package=lp.ref,
        evidence=Evidence(lp.lockfile_path, lp.line, f"{lp.ref.name} {lp.ref.version}"),
        confidence=confidence,
        severity=severity,
        message=message,
        remediation=fix,
        content_hash=lp.integrity,
    )


def _odd_changes(old: Locked, new: Locked) -> Iterator[Finding]:
    for key, entries in sorted(new.items()):
        before = old.get(key, [])
        hashes: dict[tuple[str, str], set[str]] = defaultdict(set)
        for lp in before:
            if lp.integrity:
                hashes[(lp.ref.version, _algorithm(lp.integrity))].add(lp.integrity)
        hosts = {h for h in map(_host, before) if h}
        ran_code = any(lp.has_install_script for lp in before)
        reported: set[str] = set()
        for lp in entries:
            known = hashes.get((lp.ref.version, _algorithm(lp.integrity)))
            if lp.integrity and known and lp.integrity not in known and "D-HASH" not in reported:
                reported.add("D-HASH")
                yield _finding(
                    "D-HASH", lp, Severity.HIGH, Confidence.HIGH,
                    f"'{lp.ref.name}' {lp.ref.version} has the same version but different contents",
                    "Do not install. Regenerate the lockfile from the manifest and compare.",
                )  # fmt: skip
            if hosts and _host(lp) and _host(lp) not in hosts and "D-SOURCE" not in reported:
                reported.add("D-SOURCE")
                yield _finding(
                    "D-SOURCE", lp, Severity.HIGH, Confidence.MEDIUM,
                    f"'{lp.ref.name}' now downloads from '{_host(lp)}' instead of '{sorted(hosts)[0]}'",
                    "Confirm the team meant to change registries.",
                )  # fmt: skip
            if lp.has_install_script and not ran_code and "D-SCRIPT" not in reported:
                reported.add("D-SCRIPT")
                yield _finding(
                    "D-SCRIPT", lp, Severity.HIGH if before else Severity.MEDIUM, Confidence.MEDIUM,
                    f"'{lp.ref.name}' {lp.ref.version} "
                    + ("now runs a script at install; earlier versions did not" if before
                       else "is new and runs a script at install"),
                    "Read the script before installing: `npm ci --ignore-scripts`, then `stowscan scan`.",
                )  # fmt: skip


def _changes(old: Locked, new: Locked) -> Iterator[PackageChange]:
    for key in sorted(old.keys() | new.keys()):
        ecosystem, _ = key
        before = sorted({lp.ref.version for lp in old.get(key, [])})
        after = sorted({lp.ref.version for lp in new.get(key, [])})
        if before != after:
            name = (new.get(key) or old[key])[0].ref.name
            yield PackageChange(ecosystem, name, ", ".join(before), ", ".join(after))


def compare(
    old_root: Path,
    new_root: Path,
    corpus: Corpus,
    *,
    ecosystems: list[str] | None = None,
    intel: Intel | None = None,
    exclude: tuple[str, ...] = (),
    ignore_rules: tuple[str, ...] = (),
    generated_at: str | None = None,
) -> Report:
    """Report on `new_root` holding only what `old_root` did not already have."""
    from stowscan.ecosystems import ALL_ECOSYSTEMS

    selected = ecosystems or sorted(ALL_ECOSYSTEMS)

    def run(root: Path) -> Report:
        return scan(
            root, corpus, selected, generated_at,
            intel=intel, exclude=exclude, scan_installed=False, ignore_rules=ignore_rules,
        )  # fmt: skip

    accepted = {f.fingerprint() for f in run(old_root).findings}
    report = run(new_root)
    report.findings = [f for f in report.findings if f.fingerprint() not in accepted]
    old, new = _locked(old_root, selected, exclude), _locked(new_root, selected, exclude)
    if old:  # with no earlier lockfile, everything would count as new
        report.findings += [f for f in _odd_changes(old, new) if not is_ignored(f.rule_id, ignore_rules)]
    report.changes = list(_changes(old, new))
    report.warnings += _unknown_additions(old, new, corpus)
    apply_risk_model(report)
    report.finalize()
    return report


def _unknown_additions(old: Locked, new: Locked, corpus: Corpus) -> list[str]:
    added = sorted(
        {
            new[key][0].ref.name
            for key in new.keys() - old.keys()
            if not _is_familiar(new[key][0].ref, corpus)
        }
    )
    if not added or not old:
        return []
    more = f" and {len(added) - 10} more" if len(added) > 10 else ""
    return [f"new packages that are not widely used: {', '.join(added[:10])}{more}"]


def _is_familiar(ref: PackageRef, corpus: Corpus) -> bool:
    return corpus.is_known(ref.name, ref.ecosystem) or corpus.owner_is_known(ref.name, ref.ecosystem)


def diff_commits(root: Path, base: str, head: str | None, corpus: Corpus, **options) -> Report:
    """Compare commit `base` with commit `head`, or with the working tree."""
    with tempfile.TemporaryDirectory(prefix="stowscan-diff-") as tmp:
        # Same final folder name, since some package names derive from it.
        folder = root.resolve().name or "project"
        old_root = Path(tmp) / "old" / folder
        old_root.mkdir(parents=True)
        export_commit(root, base, old_root)
        new_root = root
        if head:
            new_root = Path(tmp) / "new" / folder
            new_root.mkdir(parents=True)
            export_commit(root, head, new_root)
        report = compare(old_root, new_root, corpus, **options)
        report.target = f"{root} ({base}..{head or 'working tree'})"
        return report
