"""Download the exact releases that `stowscan compare` and `diff --contents` read.

Used only when somebody names a release (`npm:left-pad@1.3.0`) or asks for
`--contents`; a scan never comes here. It sends the package name and version to
the public registry and nothing else: no token, no cookie, no project data.

The files are saved, checked against the hash the registry lists, and never
run. That is why this exists: `pip download` can run a package's setup.py.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import tempfile
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from stowscan.archive import ArchiveError, scan_archive
from stowscan.compare import FirstPublished, Origin, compare_packages
from stowscan.core.corpus import Corpus
from stowscan.core.intel import Intel, load_intel
from stowscan.core.models import Finding, PackageChange, Report
from stowscan.core.risk import apply_risk_model
from stowscan.update import UpdateError, _download

ECOSYSTEMS = ("npm", "pypi", "cargo")
_NAME_RE = re.compile(r"(?:@[\w.~-]{1,100}/)?[\w.~-]{1,214}")
_VERSION_RE = re.compile(r"[\w.+!~-]{1,128}")
_MAX_FILE = 300 * 1024 * 1024
_HOSTS = {
    "npm": ("registry.npmjs.org",),
    "pypi": ("files.pythonhosted.org",),
    "cargo": ("static.crates.io",),
}


class FetchError(UpdateError):
    """The release could not be downloaded, or is not what the registry says."""


@dataclass(frozen=True)
class Release:
    path: Path
    origin: Origin
    note: str = ""


def parse_spec(text: str) -> tuple[str, str, str] | None:
    """'npm:@scope/name@1.0' or 'pypi:name==1.0' -> (ecosystem, name, version)."""
    ecosystem, colon, rest = text.partition(":")
    if not colon or ecosystem not in ECOSYSTEMS:
        return None
    from stowscan.check import split_spec

    name, version = split_spec(rest)
    if not _NAME_RE.fullmatch(name) or not _VERSION_RE.fullmatch(version) or ".." in name:
        raise FetchError(f"write a release as {ecosystem}:NAME@VERSION, not {text!r}")
    return ecosystem, name, version


def _json(url: str, folder: Path) -> dict[str, Any]:
    target = folder / "answer.json"
    _download(url, target)
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        raise FetchError(f"{url} did not answer with JSON") from exc
    if not isinstance(data, dict):
        raise FetchError(f"{url} did not answer with a package description")
    return data


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _verify(path: Path, algorithm: str, expected: str, what: str) -> None:
    if algorithm not in ("sha512", "sha256", "sha1") or not expected:
        raise FetchError(f"the registry lists no usable hash for {what}")
    with path.open("rb") as f:
        actual = hashlib.file_digest(f, algorithm).hexdigest()
    if actual != expected.lower():
        path.unlink()
        raise FetchError(f"{what}: the download does not match the hash in the registry")


def _save(ecosystem: str, url: str, folder: Path) -> Path:
    # The address comes from the registry's answer. It names the file it serves.
    if urlparse(url).hostname not in _HOSTS[ecosystem]:
        raise FetchError(f"the registry points to another host: {url[:200]}")
    name = re.sub(r"[^\w.+-]", "_", urlparse(url).path.rpartition("/")[2])[-150:]
    target = folder / (name or "package")
    _download(url, target, _MAX_FILE)
    return target


def _npm(name: str, version: str, folder: Path) -> Release:
    data = _json(f"https://registry.npmjs.org/{quote(name, safe='@')}/{quote(version, safe='')}", folder)
    dist = _dict(data.get("dist"))
    path = _save("npm", str(dist.get("tarball") or ""), folder)
    algorithm, _, digest = str(dist.get("integrity") or "").split(" ")[0].partition("-")
    try:
        expected = base64.b64decode(digest, validate=True).hex()
    except binascii.Error:
        expected = ""
    if not expected:
        algorithm, expected = "sha1", str(dist.get("shasum") or "")
    _verify(path, algorithm, expected, f"{name} {version}")
    publisher = str(_dict(data.get("_npmUser")).get("name") or "")
    return Release(path, Origin(publisher, bool(dist.get("attestations"))))


def _pypi(name: str, version: str, folder: Path) -> Release:
    data = _json(f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json", folder)
    files = [_dict(f) for f in data.get("urls") or []]

    def rank(file: dict[str, Any]) -> tuple[int, str]:
        filename = str(file.get("filename") or "")
        if filename.endswith("-none-any.whl"):
            return 0, filename
        if file.get("packagetype") == "bdist_wheel":  # the same system each time, if it exists
            return (1 if "manylinux" in filename and "x86_64" in filename else 2), filename
        return (3 if filename.endswith((".tar.gz", ".zip")) else 9), filename

    files.sort(key=rank)
    if not files or rank(files[0])[0] == 9:
        raise FetchError(f"PyPI has no file to read for {name} {version}")
    chosen = files[0]
    path = _save("pypi", str(chosen.get("url") or ""), folder)
    _verify(path, "sha256", str(_dict(chosen.get("digests")).get("sha256") or ""), f"{name} {version}")
    more = len(files) - 1
    note = f"read {path.name}; {more} other file(s) of {name} {version} were not compared" if more else ""
    return Release(path, Origin(), note)


def _cargo(name: str, version: str, folder: Path) -> Release:
    data = _json(f"https://crates.io/api/v1/crates/{quote(name, safe='')}/{quote(version, safe='')}", folder)
    release = _dict(data.get("version"))
    path = _save("cargo", f"https://static.crates.io/crates/{name}/{name}-{version}.crate", folder)
    _verify(path, "sha256", str(release.get("checksum") or ""), f"{name} {version}")
    return Release(path, Origin(str(_dict(release.get("published_by")).get("login") or "")))


def fetch(ecosystem: str, name: str, version: str, folder: Path) -> Release:
    """Save one release below `folder`, which must exist."""
    parse_spec(f"{ecosystem}:{name}@{version}")  # names from a lockfile are untrusted too
    return {"npm": _npm, "pypi": _pypi, "cargo": _cargo}[ecosystem](name, version, folder)


def first_published(corpus: Corpus) -> FirstPublished:
    """A function that asks a public registry when a package appeared. Names of private
    packages are not sent."""
    known: dict[tuple[str, str], date | None] = {}

    def ask(ecosystem: str, name: str) -> date | None:
        if any(name.lower().startswith(p) for p in corpus.internal_prefixes) or not _NAME_RE.fullmatch(name):
            return None
        with tempfile.TemporaryDirectory(prefix="stowscan-", ignore_cleanup_errors=True) as work:
            safe = quote(name, safe="@" if ecosystem == "npm" else "")
            try:
                if ecosystem == "npm":
                    days = [_dict(_json(f"https://registry.npmjs.org/{safe}", Path(work)).get("time")).get("created")]
                elif ecosystem == "pypi":
                    releases = _dict(_json(f"https://pypi.org/pypi/{safe}/json", Path(work)).get("releases"))
                    files = [_dict(f) for release in releases.values() for f in release or []]
                    days = [f.get("upload_time") for f in files]
                else:
                    days = [_dict(_json(f"https://crates.io/api/v1/crates/{safe}", Path(work)).get("crate")).get("created_at")]
                found = [date.fromisoformat(str(day)[:10]) for day in days if day]
            except (UpdateError, ValueError):
                return None
            return min(found, default=None)

    def cached(ecosystem: str, name: str) -> date | None:
        key = (ecosystem, name)
        if key not in known:
            known[key] = ask(ecosystem, name)
        return known[key]

    return cached


# -- a whole lockfile change --------------------------------------------------

_PUBLIC = {
    "npm": {"registry.npmjs.org", "registry.yarnpkg.com"},
    "pypi": {"pypi.org", "files.pythonhosted.org"},
    "cargo": {"github.com", "index.crates.io", "static.crates.io"},
}
_MAX_PACKAGES = 60


def _is_public(change: PackageChange, corpus: Corpus) -> bool:
    """A private package's name must not reach a public registry."""
    if any(change.name.lower().startswith(p) for p in corpus.internal_prefixes):
        return False
    return set(change.host.split()) <= _PUBLIC[change.ecosystem]


def _read_update(
    change: PackageChange, corpus: Corpus, intel: Intel, born: FirstPublished, ignore_rules: tuple[str, ...]
) -> list[Report]:
    old, new = change.before.split(", ") if change.before else [], change.after.split(", ")
    reports = []
    for version in new:
        if version in old:
            continue
        with tempfile.TemporaryDirectory(prefix="stowscan-", ignore_cleanup_errors=True) as work:
            folders = Path(work, "new"), Path(work, "old")
            for folder in folders:
                folder.mkdir()
            release = fetch(change.ecosystem, change.name, version, folders[0])
            if not old:
                reports.append(scan_archive(release.path, corpus, intel=intel, ignore_rules=ignore_rules))
                continue
            before = fetch(change.ecosystem, change.name, old[-1], folders[1])
            reports.append(
                compare_packages(
                    before.path, release.path, corpus,
                    origins=(before.origin, release.origin), intel=intel, first_published=born,
                    ignore_rules=ignore_rules,
                )
            )  # fmt: skip
    return reports


def read_updates(report: Report, corpus: Corpus, ignore_rules: tuple[str, ...] = ()) -> None:
    """Add to a `stowscan diff` report what the changed packages themselves can newly do."""
    wanted = [c for c in report.changes or [] if c.after]
    readable = [c for c in wanted if c.ecosystem in ECOSYSTEMS and _is_public(c, corpus)]
    if left_out := sorted(c.name for c in wanted if c not in readable):
        more = f" and {len(left_out) - 5} more" if len(left_out) > 5 else ""
        report.gaps.append(f"contents not read, not from a public registry Stowscan knows: {', '.join(left_out[:5])}{more}")
    if len(readable) > _MAX_PACKAGES:
        report.gaps.append(f"contents read for {_MAX_PACKAGES} of {len(readable)} changed packages")
    intel, born = load_intel(), first_published(corpus)
    for change in readable[:_MAX_PACKAGES]:
        try:
            for found in _read_update(change, corpus, intel, born, ignore_rules):
                known = {f.fingerprint() for f in report.findings}
                report.findings += [_located(f, change) for f in found.findings if f.fingerprint() not in known]
                report.gaps += [f"{change.name}: {gap}" for gap in found.gaps]
        except (UpdateError, ArchiveError, OSError) as exc:
            report.gaps.append(f"contents of {change.name} not read: {exc}")
    apply_risk_model(report)
    report.finalize()


def _located(finding: Finding, change: PackageChange) -> Finding:
    """Files inside a download are named after the package, not after a temporary folder."""
    place = re.sub(r"^(package|node_modules/(@[^/]+/)?[^/]+|\.venv/.*?/site-packages)/", "", finding.evidence.file_path)
    package = replace(finding.package, declared_in="")
    evidence = replace(finding.evidence, file_path=f"{change.name}@{change.after}/{place}")
    return replace(finding, package=package, evidence=evidence)
