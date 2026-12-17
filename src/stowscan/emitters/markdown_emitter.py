"""Markdown report, sized for a pull request comment or a CI job summary."""

from __future__ import annotations

from collections import defaultdict

from stowscan.core.models import Finding, Report
from stowscan.emitters.text_emitter import ai_disclaimer, clean, headline, summary_line, where

_MAX_ROWS = 50
_MAX_CHANGES = 200
_ESCAPES = str.maketrans(
    {
        "\\": "\\\\", "`": "'", "|": "\\|", "<": "&lt;", ">": "&gt;", "*": "\\*",
        "_": "\\_", "[": "\\[", "]": "\\]", "@": "&#64;", "#": "&#35;",
    }
)  # fmt: skip


def _text(value: str) -> str:
    """Untrusted text as prose: no markup, no links, no @mentions."""
    return clean(value).translate(_ESCAPES)


def _code(value: str) -> str:
    """Untrusted text as code. Markdown has no safe way to put a pipe or a backtick
    in a code span inside a table, so those values are spelled out in HTML."""
    text = clean(value)
    if not any(c in text for c in "`|\\"):
        return f"`{text}`"
    safe = "".join(c if c.isalnum() or c in " -./:" else f"&#{ord(c)};" for c in text)
    return f"<code>{safe}</code>"


def emit(report: Report) -> str:
    out = [f"## Stowscan: {headline(report)}", ""]
    if report.coverage != "none":
        counts = " · ".join(f"**{p}** {n}" for p, n in report.priority_counts().items())
        out += [f"{counts} · {summary_line(report)}", ""]

    by_package: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in report.findings:
        by_package[f.package.sort_key()].append(f)
    if report.assessments:
        out += ["| Priority | Package | Finding | Where |", "|---|---|---|---|"]
        for a in report.assessments[:_MAX_ROWS]:
            findings = by_package[a.package.sort_key()]
            messages = list(dict.fromkeys(f"**{f.rule_id}** {_text(f.message)}" for f in findings))
            out.append(
                f"| {a.priority} | {_code(a.package.name)} | {'<br>'.join(messages[:6])} "
                f"| {_code(where(findings[0]))} |"
            )
        out.append("")
        if len(report.assessments) > _MAX_ROWS:
            out += [f"{len(report.assessments) - _MAX_ROWS} more packages have findings.", ""]
    elif report.coverage != "none":
        out += ["No new findings." if report.changes is not None else "No findings.", ""]

    if report.ai_review:
        out += ["**AI review**", ""]
        for n in report.ai_review.notes:
            parts = " ".join(_text(t) for t in (n.what, n.why, n.next_step) if t)
            out.append(f"- {_code(n.package)} **{n.verdict}**: {parts}")
        out += ["", _text(ai_disclaimer(report.ai_review)), ""]
    if report.changes:
        out += [f"<details><summary>{len(report.changes)} locked package(s) changed</summary>", ""]
        out += ["| Package | Before | After |", "|---|---|---|"]
        for c in report.changes[:_MAX_CHANGES]:
            before = _code(c.before) if c.before else "new"
            after = _code(c.after) if c.after else "removed"
            out.append(f"| {_code(c.name)} | {before} | {after} |")
        if len(report.changes) > _MAX_CHANGES:
            out += ["", f"{len(report.changes) - _MAX_CHANGES} more."]
        out += ["", "</details>", ""]
    if report.gaps:
        out += ["**Not covered**", "", *(f"- {_text(g)}" for g in report.gaps), ""]
    if report.warnings:
        out += ["**Notes**", "", *(f"- {_text(w)}" for w in report.warnings), ""]
    return "\n".join(out).rstrip() + "\n"
