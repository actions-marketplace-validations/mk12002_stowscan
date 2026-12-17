"""R4 — Lockfile integrity: drift, hashes, swapped packages, where code comes from."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from urllib.parse import unquote

from stowscan.core.corpus import Corpus
from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    LockedPackage,
    PackageRef,
    ScanContext,
    Severity,
    url_host,
)

CATALOG = [
    {
        "id": "R4-DRIFT",
        "name": "Manifest/lockfile drift",
        "description": "Direct dependencies missing from the lockfile beside their manifest, or locked versions incompatible with the declared range (conservative major-version check).",
        "fp_note": "Workspace tooling and intentional overrides cause benign drift; treat as a review prompt.",
    },
    {
        "id": "R4-HASH",
        "name": "Integrity hash issues",
        "description": "Missing integrity fields where the lockfile format supports them, or algorithm downgrades (sha1 where sha512 is standard).",
        "fp_note": "Old lockfiles predate sha512 defaults; regenerate rather than panic.",
    },
    {
        "id": "R4-MISMATCH",
        "name": "Swapped package",
        "description": "A lockfile entry downloads a different package or version than the one it claims to be. This is how a lockfile-only pull request injects code.",
        "fp_note": "Rare. Aliases are recognized and excluded; some private registries use unusual URLs.",
    },
    {
        "id": "R4-REGISTRY",
        "name": "Registry URL anomalies",
        "description": "Resolved URLs pointing at non-standard registries, http:// where https:// is standard, or IP-literal registry hosts. A registry most of the lockfile uses is reported once, as a mirror.",
        "fp_note": "Private mirrors are common. Name yours with --trusted-registry HOST to silence this.",
    },
    {
        "id": "R4-SOURCE",
        "name": "Non-registry source",
        "description": "A dependency installs from a git repository or a plain URL instead of a registry, so it has no published, immutable version.",
        "fp_note": "Often deliberate for forks. Pinning a full commit hash makes it reproducible and lowers the priority.",
    },
]

_STANDARD_REGISTRY_HOSTS = {
    "npm": {"registry.npmjs.org", "registry.yarnpkg.com"},
    # PyTorch publishes its CPU and CUDA builds only on its own index.
    "pypi": {"pypi.org", "files.pythonhosted.org", "download.pytorch.org", "download-r2.pytorch.org"},
    "go": {"proxy.golang.org", "sum.golang.org"},
    "cargo": {"crates.io", "static.crates.io", "index.crates.io"},
}
# Cargo.lock "source" strings: registry+https://github.com/rust-lang/crates.io-index
_CARGO_STANDARD_SOURCES = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)

_IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_SIMPLE_RANGE_RE = re.compile(r"^[\^~=v\s]*(\d+)(?:\.[\dx*]+){0,2}(?:[-+][\w.+-]*)?$")
_MAJOR_RE = re.compile(r"(\d+)")
_COMMIT_RE = re.compile(r"(?:[#@]|/archive/)([0-9a-f]{40}|[0-9a-f]{64})\b|#sha256=[0-9a-f]{64}\b")
_NPM_TARBALL_RE = re.compile(r"/((?:@[^/]+/)?[^/]+)/-/([^/?#]+)\.tgz")
_MIRROR_MIN_PACKAGES = 3


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    return [
        *_drift(ctx),
        *_integrity(ctx),
        *_mismatches(ctx),
        *_registries(ctx, corpus),
        *_sources(ctx),
    ]


def _finding(
    rule_id: str,
    ref: PackageRef,
    evidence: Evidence,
    severity: Severity,
    confidence: Confidence,
    message: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        package=ref,
        evidence=evidence,
        confidence=confidence,
        severity=severity,
        message=message,
        remediation=remediation,
        content_hash=evidence.snippet,
    )


# -- drift -------------------------------------------------------------------


def _folder(path: str) -> str:
    return path.rpartition("/")[0]


def _major(version: str) -> str:
    m = _MAJOR_RE.search(version)
    return m.group(1) if m else ""


def _drift(ctx: ScanContext) -> Iterator[Finding]:
    """Compare each manifest with the lockfiles in the same folder. A manifest
    without one (an example, a workspace member) has nothing to drift from."""
    locked: dict[str, dict[str, list[LockedPackage]]] = defaultdict(lambda: defaultdict(list))
    for lp in ctx.locked:
        by_name = locked[_folder(lp.lockfile_path)]
        by_name[lp.ref.normalized].append(lp)
        if lp.ref.alias:
            by_name[lp.ref.alias.lower()].append(lp)

    seen: set[tuple[str, str]] = set()
    for dep in ctx.declared:
        folder = _folder(dep.declared_in)
        if folder not in locked or (folder, dep.normalized) in seen | ctx.unlocked:
            continue
        if dep.ecosystem != ctx.ecosystem or dep.version == "v0.0.0":
            continue  # Go's placeholder for a module that lives in this repo
        if "requirements" in dep.declared_in or "constraints" in dep.declared_in:
            continue  # a separate pip workflow; poetry.lock does not cover it
        seen.add((folder, dep.normalized))
        entries = locked[folder].get(dep.normalized)
        if not entries:
            yield _finding(
                "R4-DRIFT",
                dep,
                Evidence(dep.declared_in, 0, f"{dep.name} {dep.version}".strip()),
                Severity.MEDIUM,
                Confidence.MEDIUM,
                f"'{dep.name}' is declared in the manifest but absent from the lockfile "
                "— the lock does not cover what will be installed",
                "Regenerate the lockfile and commit it together with the manifest.",
            )
            continue
        m = _SIMPLE_RANGE_RE.match(dep.version)
        if not m or dep.source:
            continue
        top = min(lp.depth for lp in entries)
        direct = [lp for lp in entries if lp.depth == top and lp.ref.version]
        if direct and all(_major(lp.ref.version) != m.group(1) for lp in direct):
            lp = direct[0]
            yield _finding(
                "R4-DRIFT",
                lp.ref,
                Evidence(
                    lp.lockfile_path, lp.line, f"declared {dep.version!r} but locked {lp.ref.version!r}"
                ),
                Severity.MEDIUM,
                Confidence.MEDIUM,
                f"'{lp.ref.name}' locked at {lp.ref.version} which is outside the declared "
                f"range {dep.version} — lockfile drift",
                "Regenerate the lockfile; verify the locked version was not swapped.",
            )


# -- integrity hashes --------------------------------------------------------


def _integrity(ctx: ScanContext) -> Iterator[Finding]:
    for lp in ctx.locked:
        name, version = lp.ref.name, lp.ref.version
        where = (lp.lockfile_path, lp.line)
        if ctx.ecosystem == "npm" and not lp.ref.source:
            remote = lp.registry_url.startswith(("http://", "https://"))
            if remote and version and not lp.integrity:
                yield _finding(
                    "R4-HASH",
                    lp.ref,
                    Evidence(*where, f"{name}@{version}: no integrity field"),
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    f"lockfile entry for '{name}' has no integrity hash",
                    "Regenerate the lockfile with a current npm to restore integrity pinning.",
                )
            elif lp.integrity.startswith("sha1-"):
                yield _finding(
                    "R4-HASH",
                    lp.ref,
                    Evidence(*where, lp.integrity[:60]),
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    f"integrity hash for '{name}' uses sha1 where sha512 is standard — algorithm downgrade",
                    "Regenerate the lockfile; sha1 pins are forgeable in principle and outdated in practice.",
                )
        elif (
            ctx.ecosystem == "cargo"
            and lp.registry_url.startswith(("registry+", "sparse+"))
            and not lp.integrity
        ):
            yield _finding(
                "R4-HASH",
                lp.ref,
                Evidence(*where, f"{name} {version}: no checksum"),
                Severity.MEDIUM,
                Confidence.MEDIUM,
                f"Cargo.lock entry for '{name}' has no checksum",
                "Regenerate Cargo.lock; registry packages should always carry a checksum.",
            )


# -- swapped packages --------------------------------------------------------


def _mismatches(ctx: ScanContext) -> Iterator[Finding]:
    if ctx.ecosystem != "npm":
        return
    # Names each manifest asks for by their own name, so that a lock entry
    # quietly aliasing one of them to something else stands out.
    plain = {
        (_folder(d.declared_in), d.normalized) for d in ctx.declared if not d.alias and not d.source
    }
    for lp in ctx.locked:
        claimed, actual = "", ""
        m = _NPM_TARBALL_RE.search(unquote(lp.registry_url))
        if m:
            url_name, filename = m.group(1), m.group(2)
            expected = f"{lp.ref.name.rsplit('/', 1)[-1]}-{lp.ref.version}"
            if url_name.lower() != lp.ref.name.lower():
                claimed, actual = lp.ref.name, url_name
            elif lp.ref.version and filename.split("+")[0] != expected.split("+")[0]:
                claimed, actual = f"{lp.ref.name} {lp.ref.version}", f"{filename}.tgz"
        alias = lp.ref.alias
        if not claimed and alias and lp.depth <= 1:
            if (_folder(lp.lockfile_path), alias.lower()) in plain:
                claimed, actual = alias, lp.ref.name
        if not claimed and lp.ref.source == "git" and lp.depth <= 1:
            if (_folder(lp.lockfile_path), lp.ref.normalized) in plain:
                claimed, actual = lp.ref.name, "code from a git repository"
        if claimed:
            yield _finding(
                "R4-MISMATCH",
                lp.ref,
                Evidence(lp.lockfile_path, lp.line, f"{claimed} -> {lp.registry_url or actual}"[:200]),
                Severity.HIGH,
                Confidence.HIGH,
                f"the lockfile entry for '{claimed}' installs '{actual}' instead",
                "Do not install. Find the commit that changed this line, then regenerate the lockfile from the manifest.",
            )


# -- registries --------------------------------------------------------------

_REGISTRY_FIX = (
    "If this is your own registry, pass --trusted-registry {host}. Otherwise "
    "regenerate the lockfile against the standard registry and diff the result."
)


def _registry_host(lp: LockedPackage) -> str:
    return url_host(lp.registry_url)


def _registries(ctx: ScanContext, corpus: Corpus) -> Iterator[Finding]:
    standard = _STANDARD_REGISTRY_HOSTS.get(ctx.ecosystem, set())
    chosen = {(d.normalized, url_host(d.resolved_from)) for d in ctx.declared if d.source}
    odd: dict[str, list[LockedPackage]] = defaultdict(list)
    hosts: Counter[str] = Counter()
    for lp in ctx.locked:
        url = lp.registry_url
        if not url or lp.ref.source == "git":
            continue
        host = _registry_host(lp)
        if not host:
            continue
        hosts[host] += 1
        if host in corpus.trusted_registries:
            continue
        if "http://" in url[:20]:
            yield _registry_finding(
                lp, host, f"'{lp.ref.name}' resolves over plaintext http: {url}", Confidence.HIGH
            )
        if _IP_HOST_RE.match(host):
            yield _registry_finding(
                lp, host, f"'{lp.ref.name}' resolves from an IP-literal host: {url}", Confidence.HIGH
            )
        elif (lp.ref.normalized, host) in chosen:
            continue  # the manifest asks for this very address: R4-SOURCE covers it
        elif not url.startswith(_CARGO_STANDARD_SOURCES) and host not in standard:
            odd[host].append(lp)

    total = sum(hosts.values())
    for host, packages in sorted(odd.items()):
        if len(packages) >= _MIRROR_MIN_PACKAGES and len(packages) * 2 > total:
            # The whole project resolves here: a company mirror, most likely.
            first = packages[0]
            yield _finding(
                "R4-REGISTRY",
                PackageRef(f"<registry:{host}>", f"<registry:{host}>", ctx.ecosystem),
                Evidence(first.lockfile_path, first.line, host),
                Severity.LOW,
                Confidence.LOW,
                f"{len(packages)} packages resolve from '{host}', which looks like a private mirror",
                _REGISTRY_FIX.format(host=host),
            )
            continue
        for lp in packages:
            yield _registry_finding(
                lp,
                host,
                f"'{lp.ref.name}' resolves from non-standard registry host '{host}'",
                Confidence.MEDIUM,
            )


def _registry_finding(lp: LockedPackage, host: str, message: str, confidence: Confidence) -> Finding:
    return _finding(
        "R4-REGISTRY",
        lp.ref,
        Evidence(lp.lockfile_path, lp.line, lp.registry_url[:200]),
        Severity.HIGH,
        confidence,
        message,
        _REGISTRY_FIX.format(host=host),
    )


# -- git and URL dependencies ------------------------------------------------


def _sources(ctx: ScanContext) -> Iterator[Finding]:
    locked_exactly = {
        lp.ref.normalized for lp in ctx.locked if lp.ref.source == "git" or (lp.ref.source and lp.integrity)
    }
    for dep in ctx.declared:
        if not dep.source:
            continue
        url = dep.resolved_from
        insecure = re.match(r"(\w{1,8}\+)?(http|git)://", url)
        pinned = bool(_COMMIT_RE.search(url)) or dep.normalized in locked_exactly
        if insecure:
            severity, what = Severity.HIGH, "over an unencrypted connection"
        elif pinned:
            severity, what = Severity.LOW, "pinned to a commit"
        else:
            severity, what = Severity.MEDIUM, "without pinning a commit or a hash"
        yield _finding(
            "R4-SOURCE",
            dep,
            Evidence(dep.declared_in, 0, f"{dep.name}: {url}"[:200]),
            severity,
            Confidence.HIGH,
            f"'{dep.name}' installs from a {'git repository' if dep.source == 'git' else 'plain URL'}, {what}",
            "Prefer a registry release. If you need this source, pin the full commit hash and use https.",
        )
    # Transitive git dependencies: something you chose pulls unreviewed code.
    direct = {d.normalized for d in ctx.declared}
    for lp in ctx.locked:
        if lp.ref.source == "git" and lp.ref.normalized not in direct:
            yield _finding(
                "R4-SOURCE",
                lp.ref,
                Evidence(lp.lockfile_path, lp.line, lp.registry_url[:200]),
                Severity.LOW,
                Confidence.HIGH,
                f"'{lp.ref.name}' is pulled in from a git repository, not a registry",
                "Find which dependency needs it and whether a published release exists.",
            )
