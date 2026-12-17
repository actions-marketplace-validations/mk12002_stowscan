"""R5 — Structural signals (offline-derivable only).

Richer structural signals — maintainer changes, publish timestamps, download
counts — require registry APIs and are explicitly OUT of scope for offline
scanning. That limitation is stated in the docs, never faked.
"""

from __future__ import annotations

from stowscan.core.corpus import Corpus
from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    ScanContext,
    Severity,
)

CATALOG = [
    {
        "id": "R5-VERSION",
        "name": "Version anomaly",
        "description": "A locked version wildly ahead of anything plausible (e.g. major >= 90): the classic dependency-confusion 'version 99.99.99' shape.",
        "fp_note": "A few legitimate projects use date-like or huge versions; LOW severity keeps this informational.",
    },
    {
        "id": "R5-OUTSIDE",
        "name": "Dependency outside the registry",
        "description": "A published npm package depends on code from a git repository or a plain web address. No registry scans that code or can take it down. Several 2026 npm worms delivered their payload this way.",
        "fp_note": "Rare but legal: a few packages point at a fork. None of 1,632 installed packages used for calibration did.",
    },
    {
        "id": "R5-DEPTH",
        "name": "Deep transitive chain",
        "description": "Unusually deep transitive nesting visible in the lockfile (npm lock v2/v3 paths).",
        "fp_note": "Deep chains are common in the npm ecosystem; informational only, meaningful when paired with other findings.",
    },
]

_ANOMALOUS_MAJOR = 90
_DEPTH_THRESHOLD = 6
_CALENDAR_YEARS = range(1990, 2100)  # 2024.1.0 is a date, not an override


def _major(version: str) -> int | None:
    digits = ""
    for ch in version.lstrip("^~=<>!v "):
        if ch.isdigit():
            digits += ch
        else:
            break
    return int(digits) if digits else None


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    for lp in ctx.locked:
        major = _major(lp.ref.version)
        if (
            major is not None
            and major >= _ANOMALOUS_MAJOR
            and major not in _CALENDAR_YEARS
            and not lp.ref.source
            and lp.ref.normalized not in seen
        ):
            # Suppress for corpus-known packages: famous projects with large
            # legitimate major versions (browsers-adjacent tooling etc).
            if corpus.is_known(lp.ref.name, ctx.ecosystem):
                continue
            seen.add(lp.ref.normalized)
            findings.append(
                Finding(
                    rule_id="R5-VERSION",
                    package=lp.ref,
                    evidence=Evidence(
                        file_path=lp.lockfile_path,
                        line=lp.line,
                        snippet=f"{lp.ref.name}@{lp.ref.version}",
                    ),
                    confidence=Confidence.LOW,
                    severity=Severity.LOW,
                    message=(
                        f"'{lp.ref.name}' is locked at version "
                        f"{lp.ref.version}; implausibly high versions are the "
                        "classic dependency-confusion override shape"
                    ),
                    remediation=(
                        "Check where this version actually resolves from; "
                        "confusion attacks publish absurd versions to win "
                        "resolution races."
                    ),
                )
            )

    outside = [(lp.ref, lp.outside, lp.lockfile_path, lp.line) for lp in ctx.locked if not lp.ref.source]
    outside += [(ref, needs, manifest, 0) for ref, needs, manifest in ctx.outside]
    told: set[str] = set()
    for ref, needs, file_path, line in outside:
        if not needs or ref.normalized in told:
            continue
        told.add(ref.normalized)
        findings.append(
            Finding(
                rule_id="R5-OUTSIDE",
                package=ref,
                evidence=Evidence(file_path, line, ", ".join(needs)[:200]),
                confidence=Confidence.HIGH,
                severity=Severity.HIGH,
                message=f"the published package '{ref.name}' pulls in code that no registry has checked",
                remediation=(
                    "Look at that exact commit or address before installing, and compare with an "
                    "earlier release of the package. Recent worms spread this way."
                ),
            )
        )

    for lp in ctx.locked:
        if lp.depth >= _DEPTH_THRESHOLD and lp.ref.normalized not in seen:
            seen.add(lp.ref.normalized)
            findings.append(
                Finding(
                    rule_id="R5-DEPTH",
                    package=lp.ref,
                    evidence=Evidence(
                        file_path=lp.lockfile_path,
                        line=lp.line,
                        snippet=f"nesting depth {lp.depth}",
                    ),
                    confidence=Confidence.LOW,
                    severity=Severity.LOW,
                    message=(
                        f"'{lp.ref.name}' sits {lp.depth} levels deep in the "
                        "dependency tree — deep single-package chains are a "
                        "place risky packages hide"
                    ),
                    remediation="Informational; investigate only if this package also fires other rules.",
                )
            )
    return findings
