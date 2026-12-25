"""R1 — Typosquatting.

Every dependency name the corpus does not know, direct or transitive, is
compared against the popular names worth imitating, using two detectors
grounded in the SpellBound / TypoGard / TypoSmart literature:

  * lexical edit distance — Damerau-Levenshtein, with keyboard-adjacent,
    homoglyph and transposition edits weighted above plain ones;
  * structural transformations that edit distance misses — affixes, token
    reordering, pluralization, delimiter changes, npm scope-strip.

What keeps false positives down, in order of effect: a name the corpus knows
is never a suspect; a name only a known owner could publish (`@babel/x`,
`github.com/google/x`) is a sibling, not a squat; and the weaker the
resemblance, the lower the confidence. docs/CALIBRATION.md has the numbers.
"""

from __future__ import annotations

from collections.abc import Iterator

from stowscan.core.corpus import (
    Corpus,
    latin_lookalike,
    normalize_name,
    strip_npm_scope,
    substitution_kind,
)
from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    PackageRef,
    ScanContext,
    Severity,
)

CATALOG = [
    {
        "id": "R1",
        "name": "Typosquatting",
        "description": (
            "Dependency name is within 1-2 edits of a widely known package "
            "(keyboard-adjacent/homoglyph/transposition weighted higher), or a "
            "structural variant of one (prefix/suffix augmentation, token "
            "reordering, pluralization, delimiter change, npm scope-strip), but "
            "is not on the popular-package list itself."
        ),
        "fp_note": (
            "Legitimate forks and plugins sit near famous names. Affixes, "
            "reorderings, plurals and two-edit matches are LOW confidence by design."
        ),
    },
    {
        "id": "R1-ALIAS",
        "name": "Masquerading alias",
        "description": (
            "An npm alias, Cargo rename or Go replace directive installs one package under the name of "
            "a different, well-known one."
        ),
        "fp_note": "Maintained forks are installed this way on purpose; confirm the target is the fork you meant.",
    },
]

_MIN_LENGTH = 4  # shorter names collide by accident
_MIN_LENGTH_TWO_EDITS = 8

_KIND_TEXT = {
    "keyboard": "a keyboard-adjacent substitution",
    "homoglyph": "a visually confusable substitution",
    "transposition": "a character transposition",
    "delimiter": "a delimiter variant",
    "scope-strip": "a scope-stripped imitation",
    "affix": "a prefix/suffix augmentation",
    "reorder": "a reordering of the same name parts",
    "pluralize": "a pluralization",
    "plain": "1 edit",
    "two-edits": "2 edits",
}
_STRONG = ("keyboard", "homoglyph", "transposition", "delimiter", "scope-strip")


def closest(name: str, ecosystem: str, corpus: Corpus) -> tuple[str, str] | None:
    """The popular package `name` most resembles, as (package, kind)."""
    query = normalize_name(name, ecosystem)
    imitated = latin_lookalike(name)
    if imitated and corpus.is_known(imitated, ecosystem):
        return imitated, "homoglyph"
    if (
        len(query) < _MIN_LENGTH
        or corpus.is_known(name, ecosystem)
        or corpus.owner_is_known(name, ecosystem)
    ):
        return None
    candidates: list[tuple[int, int, str, str]] = []

    def add(known: str, kind: str) -> None:
        weight = 0 if kind in _STRONG else 1 if kind == "plain" else 2 if kind != "two-edits" else 3
        rank = corpus.rank(known, ecosystem)
        candidates.append((weight, 10**6 if rank is None else rank, known, kind))

    two_edits = len(query) >= _MIN_LENGTH_TWO_EDITS
    for known, distance in corpus.nearest(name, ecosystem, max_distance=2 if two_edits else 1):
        if distance == 2:
            if corpus.is_top_tier(known, ecosystem):
                add(known, "two-edits")
        else:
            add(known, substitution_kind(query, normalize_name(known, ecosystem)) or "plain")
    for known, kind in corpus.structural_nearest(name, ecosystem):
        add(known, kind)
    if ecosystem == "npm" and "-" in query:
        # `types-lodash` imitating `@types/lodash`.
        scope, _, rest = query.partition("-")
        scoped = f"@{scope}/{rest}"
        if corpus.is_known(scoped, "npm") and strip_npm_scope(scoped) == query:
            add(scoped, "scope-strip")
    if not candidates:
        return None
    _, _, known, kind = min(candidates)
    return known, kind


def _grade(kind: str, famous: bool) -> tuple[Confidence, Severity]:
    if kind in _STRONG:
        return (Confidence.HIGH, Severity.HIGH) if famous else (Confidence.MEDIUM, Severity.MEDIUM)
    if kind == "plain":
        return Confidence.MEDIUM, Severity.MEDIUM
    if kind == "two-edits" or not famous:
        return Confidence.LOW, Severity.LOW
    return Confidence.LOW, Severity.MEDIUM


def _candidates(ctx: ScanContext) -> Iterator[tuple[PackageRef, int]]:
    for dep in ctx.declared:
        yield dep, 0
    for lp in ctx.locked:
        yield lp.ref, lp.line
    for ref in ctx.installed:
        if ref.version:  # without one it never came from a registry
            yield ref, 0


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    direct = {d.normalized for d in ctx.declared}

    for dep, line in _candidates(ctx):
        if dep.normalized in seen or dep.source:
            continue  # a git or URL dependency is not looked up by name
        seen.add(dep.normalized)
        match = closest(dep.name, dep.ecosystem, corpus)
        if match is None:
            continue
        known, kind = match
        confidence, severity = _grade(kind, corpus.is_top_tier(known, dep.ecosystem))
        how = ""
        if dep.normalized not in direct:
            # Nobody here typed this name, so only a close imitation is worth a stop.
            how = " It is pulled in by another dependency."
            severity = severity if severity >= Severity.HIGH else Severity.LOW
        findings.append(
            Finding(
                rule_id="R1",
                package=dep,
                evidence=Evidence(
                    file_path=dep.declared_in,
                    line=line,
                    snippet=f"{dep.name} {dep.version}".strip(),
                ),
                confidence=confidence,
                severity=severity,
                message=(
                    f"'{dep.name}' is {_KIND_TEXT[kind]} away from the well-known "
                    f"package '{known}' and is not on the popular-package list itself "
                    f"— possible typosquat.{how}"
                ),
                remediation=(
                    f"Verify the dependency name. If you meant '{known}', "
                    f"remove '{dep.name}' and pin '{known}' explicitly. "
                    "If the name is intentional, confirm the package's "
                    "provenance before trusting it."
                ),
            )
        )

    findings.extend(_masquerading_aliases(ctx, corpus))
    return findings


def _masquerading_aliases(ctx: ScanContext, corpus: Corpus) -> Iterator[Finding]:
    for dep in ctx.declared:
        if not dep.alias or dep.ecosystem not in ("npm", "cargo", "go"):
            continue
        if (
            not corpus.is_known(dep.alias, dep.ecosystem)
            or corpus.is_known(dep.name, dep.ecosystem)
            or corpus.owner_is_known(dep.name, dep.ecosystem)
        ):
            continue
        yield Finding(
            rule_id="R1-ALIAS",
            package=dep,
            evidence=Evidence(dep.declared_in, 0, f"{dep.alias} -> {dep.name} {dep.version}".strip()),
            confidence=Confidence.MEDIUM,
            # Go projects replace modules with forks routinely.
            severity=Severity.LOW if dep.ecosystem == "go" else Severity.MEDIUM,
            message=(
                f"code that imports '{dep.alias}' gets '{dep.name}' instead, "
                "a package the popularity corpus does not know"
            ),
            remediation=f"Confirm '{dep.name}' is the fork you intended, and who maintains it.",
            content_hash=dep.name,
        )
