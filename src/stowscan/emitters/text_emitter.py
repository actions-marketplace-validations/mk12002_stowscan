"""Terminal report: the worst first, one block per package."""

from __future__ import annotations

from collections import defaultdict

from stowscan.core.models import AiReview, Finding, Priority, Report

_COLORS = {
    Priority.P0: "\033[1;97;41m",
    Priority.P1: "\033[1;31m",
    Priority.P2: "\033[33m",
    Priority.P3: "\033[2m",
}
_RESET, _BOLD, _DIM, _GREEN = "\033[0m", "\033[1m", "\033[2m", "\033[32m"
_LABELS = {
    Priority.P0: "stop",
    Priority.P1: "investigate",
    Priority.P2: "verify",
    Priority.P3: "note",
}
_MAX_PACKAGES = 50
_MAX_CHANGES = 40


def clean(text: str) -> str:
    """Scanned text is untrusted: an escape sequence in a package name could
    otherwise rewrite what the terminal shows."""
    return "".join(c if c.isprintable() else "?" for c in text)


def where(finding: Finding) -> str:
    line = f":{finding.evidence.line}" if finding.evidence.line else ""
    return f"{finding.evidence.file_path}{line}"


def headline(report: Report) -> str:
    """The score, or the reason there is none."""
    if report.coverage == "none":
        return "not analyzed (no supported manifest, lockfile or configuration found)"
    suffix = " (partial coverage)" if report.coverage == "partial" else ""
    return f"{report.project_score}/100{suffix}"


def ai_disclaimer(review: AiReview) -> str:
    return (
        f"AI lines were written by {clean(review.model)} ({review.provider}). They can be wrong, "
        "and did not change any priority or the score."
    )


def _count(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def summary_line(report: Report) -> str:
    stats = report.stats
    scanned = stats.get("locked", 0) or stats.get("declared", 0)
    parts = [_count(scanned, "dependency", "dependencies"), _count(stats.get("scripts", 0), "auto-run script")]
    if stats.get("installed"):
        parts.append(_count(stats["installed"], "installed package"))
    return f"{', '.join(parts)} in {', '.join(report.ecosystems_scanned)}"


def emit(report: Report, color: bool = False, verbose: bool = False) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    out = [f"{paint(_BOLD, 'stowscan')} {report.tool_version}  {clean(report.target)}", ""]
    if report.changes is not None:
        out += _change_lines(report)

    by_package: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in report.findings:
        by_package[f.package.sort_key()].append(f)

    notes = {n.package: n for n in report.ai_review.notes} if report.ai_review else {}
    shown = report.assessments if verbose else report.assessments[:_MAX_PACKAGES]
    for a in shown:
        badge = paint(_COLORS[a.priority], f" {a.priority} {_LABELS[a.priority]} ")
        out.append(f"{badge} {paint(_BOLD, clean(a.package.name))}  {a.package.ecosystem}")
        findings = by_package[a.package.sort_key()]
        seen: set[tuple[str, str]] = set()
        for f in findings:
            if (f.rule_id, f.message) in seen:
                continue
            seen.add((f.rule_id, f.message))
            out.append(f"    {f.rule_id:12} {clean(f.message)}")
            detail = f"{where(f)}  {f.evidence.snippet[:100]}".rstrip()
            out.append(paint(_DIM, f"    {'':12} {clean(detail)}"))
        worst = max(findings, key=lambda f: (f.severity, f.confidence))
        out.append(f"    {'fix':12} {clean(worst.remediation)}")
        if note := notes.get(a.package.name):
            out.append(f"    {'AI':12} {paint(_BOLD, note.verdict)}: {clean(note.what)}")
            out += [f"    {'':12} {clean(text)}" for text in (note.why, note.next_step) if text]
        out.append("")
    if len(shown) < len(report.assessments):
        out += [f"... and {len(report.assessments) - len(shown)} more; use -v to list them all", ""]

    if not report.assessments and report.coverage != "none":
        what = "No new findings." if report.changes is not None else "No findings."
        out += [paint(_GREEN, what), ""]
    out += [f"not covered: {clean(gap)}" for gap in report.gaps]
    out += [f"note: {clean(warning)}" for warning in report.warnings]
    if report.gaps or report.warnings:
        out.append("")

    out.append(f"score {headline(report)}")
    if report.coverage != "none":
        counts = report.priority_counts()
        out.append("  ".join(f"{p} {n}" for p, n in counts.items()) + f"  |  {summary_line(report)}")
    if report.ai_review:
        out.append(ai_disclaimer(report.ai_review))
    if report.findings:
        out.append("run `stowscan explain RULE` for what a rule means and when it is wrong")
    return "\n".join(out) + "\n"


def _change_lines(report: Report) -> list[str]:
    changes = report.changes or []
    if not changes:
        return ["No package version was added, removed or changed.", ""]
    marks = {"added": "+", "removed": "-", "changed": "~"}
    lines = [f"{len(changes)} locked package(s) changed"]
    for c in changes[:_MAX_CHANGES]:
        versions = {"added": c.after, "removed": c.before}.get(c.kind, f"{c.before} -> {c.after}")
        lines.append(f"  {marks[c.kind]} {clean(c.name)} {clean(versions)}")
    if len(changes) > _MAX_CHANGES:
        lines.append(f"  ... and {len(changes) - _MAX_CHANGES} more")
    return [*lines, ""]
