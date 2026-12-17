"""R2 — Dependency confusion.

With user-supplied internal namespace patterns (--internal-prefix), any
matching dependency that would resolve from a public registry is a
high-confidence finding. Without configuration, internal-*looking* names are
flagged at LOW confidence only. Mixed-registry lockfiles (same scope resolving
partly private, partly public) are flagged as a tamper-adjacent signal.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator

from stowscan.core.corpus import Corpus
from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    PackageRef,
    ScanContext,
    Severity,
    url_host,
)

CATALOG = [
    {
        "id": "R2",
        "name": "Dependency confusion",
        "description": (
            "A dependency matching an internal namespace would resolve from "
            "the public registry (HIGH confidence with --internal-prefix; "
            "LOW-confidence heuristic otherwise), or a lockfile mixes private "
            "and public registries within one scope."
        ),
        "fp_note": (
            "Companies legitimately publish public packages under a brand "
            "prefix, and legitimate private mirrors exist. Explicit prefixes "
            "are the reliable signal; heuristic matches are LOW confidence "
            "by design."
        ),
    },
    {
        "id": "R2-INDEX",
        "name": "Extra package index",
        "description": (
            "pip is configured with an additional index, a find-links page or an "
            "unsafe uv index strategy. pip takes the highest version from any "
            "index, so a public package can outrank an internal one."
        ),
        "fp_note": (
            "PyTorch and others document this setup. uv's explicit indexes and "
            "Poetry's explicit sources avoid the problem and are not reported."
        ),
    },
]

_INTERNAL_HINT_RE = re.compile(
    r"(^|[-_.])(corp|corporate|internal|private|intranet|inhouse)([-_.]|$)"
)

_PUBLIC_REGISTRY_HOSTS = {
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
}


def _is_public_registry(url: str) -> bool | None:
    """True/False for a parseable URL, None when unknown/absent."""
    if not url:
        return None
    host = url_host(url)
    if not host:
        return None
    return host.lower() in _PUBLIC_REGISTRY_HOSTS


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    locked_by_name = {lp.ref.normalized: lp for lp in ctx.locked}

    declared = {dep.normalized for dep in ctx.declared}
    transitive = [lp.ref for lp in ctx.locked if lp.ref.normalized not in declared]
    checked: set[str] = set()
    for dep in [*ctx.declared, *transitive]:
        if dep.source or dep.normalized in checked:
            continue  # fetched from a fixed address: no registry to confuse
        checked.add(dep.normalized)
        lower = dep.name.lower()
        locked = locked_by_name.get(dep.normalized)
        url = locked.registry_url if locked else ""
        resolves_public = _is_public_registry(url)
        if url_host(url) in corpus.trusted_registries:
            resolves_public = False

        matched_prefix = next(
            (p for p in corpus.internal_prefixes if lower.startswith(p)), None
        )
        if matched_prefix:
            if resolves_public is False:
                continue  # resolves from a private registry: configured correctly
            findings.append(
                Finding(
                    rule_id="R2",
                    package=dep,
                    evidence=Evidence(
                        file_path=dep.declared_in,
                        line=0,
                        snippet=f"{dep.name} {dep.version}".strip(),
                    ),
                    confidence=Confidence.HIGH,
                    severity=Severity.HIGH,
                    message=(
                        f"'{dep.name}' matches your internal namespace "
                        f"'{matched_prefix}*' but "
                        + (
                            "resolves from a public registry"
                            if resolves_public
                            else "is not pinned to a private registry in any lockfile"
                        )
                        + " — dependency-confusion exposure"
                    ),
                    remediation=(
                        "Ensure this name is claimed/blocked on the public "
                        "registry and that your resolver is scoped to the "
                        "private registry for this namespace (e.g. npm scoped "
                        "registry config, pip --index-url with hash pinning)."
                    ),
                )
            )
        elif (
            dep.normalized in declared
            and resolves_public is None
            and _INTERNAL_HINT_RE.search(lower)
            and not corpus.is_known(dep.name, dep.ecosystem)
            and not corpus.owner_is_known(dep.name, dep.ecosystem)
        ):
            findings.append(
                Finding(
                    rule_id="R2",
                    package=dep,
                    evidence=Evidence(
                        file_path=dep.declared_in,
                        line=0,
                        snippet=f"{dep.name} {dep.version}".strip(),
                    ),
                    confidence=Confidence.LOW,
                    severity=Severity.LOW,
                    message=(
                        f"'{dep.name}' looks internal (name contains an "
                        "internal/corp marker) but no --internal-prefix is "
                        "configured; if this is a private package, it may be "
                        "exposed to dependency confusion"
                    ),
                    remediation=(
                        "If this package is internal, re-run with "
                        f"--internal-prefix {dep.name.split('-')[0]}- and pin "
                        "a private registry. If it is a genuine public "
                        "package, no action is needed."
                    ),
                )
            )

    findings.extend(_index_findings(ctx, corpus))

    # Mixed-registry lockfile: one scope/namespace resolving from more than
    # one registry host.
    by_scope: dict[str, set[str]] = defaultdict(set)
    scope_examples: dict[str, list] = defaultdict(list)
    for lp in ctx.locked:
        host = url_host(lp.registry_url)
        if not host or lp.ref.source:
            continue
        name = lp.ref.name
        scope = name.split("/")[0] if name.startswith("@") else ""
        if not scope:
            continue
        # Yarn's host is an alias of npm's: the same packages from the same place.
        by_scope[scope].add(host.lower().replace("registry.yarnpkg.com", "registry.npmjs.org"))
        scope_examples[scope].append(lp)
    for scope in sorted(by_scope):
        hosts = by_scope[scope]
        if len(hosts) > 1:
            example = scope_examples[scope][0]
            findings.append(
                Finding(
                    rule_id="R2",
                    package=example.ref,
                    evidence=Evidence(
                        file_path=example.lockfile_path,
                        line=example.line,
                        snippet=f"scope {scope} resolves from: {', '.join(sorted(hosts))}",
                    ),
                    confidence=Confidence.MEDIUM,
                    severity=Severity.MEDIUM,
                    message=(
                        f"packages in scope '{scope}' resolve from multiple "
                        f"registries ({', '.join(sorted(hosts))}); split "
                        "resolution within one scope is the dependency-"
                        "confusion attack surface"
                    ),
                    remediation=(
                        f"Pin the whole '{scope}' scope to a single registry "
                        "in your package-manager configuration."
                    ),
                )
            )
    return findings


def _index_findings(ctx: ScanContext, corpus: Corpus) -> Iterator[Finding]:
    for index in ctx.indexes:
        ref = PackageRef(
            name=f"<index:{index.url}>",
            normalized=f"<index:{index.url.lower()}>",
            ecosystem="pypi",
            declared_in=index.file_path,
        )
        host = url_host(index.url)
        plain_http = index.url.startswith("http://") and host not in ("localhost", "127.0.0.1")
        if plain_http or index.kind == "trusted-host":
            severity = Severity.HIGH if plain_http else Severity.MEDIUM
            message = (
                f"packages are fetched from '{index.url}' over an unencrypted connection"
                if plain_http
                else f"TLS certificates are not verified for '{index.url}'"
            )
            fix = "Serve the index over https with a valid certificate."
        elif index.kind == "unsafe-strategy":
            severity = Severity.MEDIUM
            message = f"uv index-strategy '{index.url}' lets any index supply any package"
            fix = "Use the default first-index strategy and pin packages to an explicit index."
        elif index.kind in ("extra-index", "find-links") and not index.url.startswith((".", "/")):
            if host in _PUBLIC_REGISTRY_HOSTS and not corpus.internal_prefixes:
                continue
            severity = Severity.MEDIUM
            message = (
                f"'{index.url}' is searched as well as the main index; whoever publishes the "
                "higher version number wins, whichever index it is on"
            )
            fix = (
                "Use one index that proxies PyPI, or pin each package to its index "
                "(uv `explicit = true`, Poetry `priority = \"explicit\"`) and require hashes."
            )
        else:
            continue
        yield Finding(
            rule_id="R2-INDEX",
            package=ref,
            evidence=Evidence(index.file_path, index.line, f"{index.kind}: {index.url}"[:200]),
            confidence=Confidence.HIGH,
            severity=severity,
            message=message,
            remediation=fix,
            content_hash=index.url,
        )
