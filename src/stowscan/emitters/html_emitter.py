"""Self-contained HTML report: inline CSS, zero external requests, readable
by a security lead. Every value is HTML-escaped; every number derives from
real findings. Confidence is visibly marked on every row."""

from __future__ import annotations

from html import escape

from stowscan.core.models import Priority, Report
from stowscan.emitters.text_emitter import ai_disclaimer

_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { font-family: Georgia, 'Times New Roman', serif; margin: 0; padding: 0;
       background: #f4f1ea; color: #1f2933; line-height: 1.55; }
main { max-width: 960px; margin: 0 auto; padding: 2.5rem 1.5rem 4rem; }
header.band { background: #1f2933; color: #f4f1ea; padding: 2rem 1.5rem; }
header.band .inner { max-width: 960px; margin: 0 auto; }
h1 { font-size: 1.6rem; margin: 0 0 .25rem; letter-spacing: .02em; }
h2 { font-size: 1.2rem; margin: 2.2rem 0 .6rem; border-bottom: 2px solid #c9bfa8; padding-bottom: .3rem; }
h3 { font-size: 1rem; margin: 1.4rem 0 .4rem; }
.meta { font-size: .85rem; color: #9aa5b1; }
.scorecard { display: flex; gap: 1.25rem; flex-wrap: wrap; align-items: stretch; margin: 1.5rem 0; }
.score { background: #fff; border: 1px solid #d3cbb8; border-radius: 8px;
         padding: 1rem 1.4rem; text-align: center; min-width: 140px; }
.score .big { font-size: 2.6rem; font-weight: bold; }
.score .label { font-size: .75rem; text-transform: uppercase; letter-spacing: .08em; color: #616e7c; }
.headline { background: #fff; border-left: 5px solid #b3541e; border-radius: 4px;
            padding: .9rem 1.2rem; margin: 1rem 0; font-style: italic; }
table { border-collapse: collapse; width: 100%; background: #fff; font-size: .85rem;
        font-family: 'Segoe UI', system-ui, sans-serif; }
.tablewrap { overflow-x: auto; }
th, td { border: 1px solid #d3cbb8; padding: .45rem .6rem; text-align: left; vertical-align: top; }
th { background: #ece5d5; text-transform: uppercase; font-size: .7rem; letter-spacing: .06em; }
tr:nth-child(even) td { background: #faf8f2; }
.badge { display: inline-block; border-radius: 3px; padding: .05rem .45rem;
         font-size: .72rem; font-weight: 600; font-family: system-ui, sans-serif; }
.p0 { background: #7f1d1d; color: #fff; } .p1 { background: #b3541e; color: #fff; }
.p2 { background: #b7791f; color: #fff; } .p3 { background: #52606d; color: #fff; }
.sev-CRITICAL { color: #7f1d1d; font-weight: 700; } .sev-HIGH { color: #b3541e; font-weight: 600; }
.sev-MEDIUM { color: #b7791f; } .sev-LOW, .sev-INFO { color: #52606d; }
.conf-HIGH { font-weight: 600; }
.conf-LOW { color: #616e7c; }
.conf-LOW::after { content: " (low confidence — verify before acting)"; font-style: italic; font-size: .95em; }
.finding { background: #fff; border: 1px solid #d3cbb8; border-radius: 6px;
           padding: .9rem 1.1rem; margin: .8rem 0; font-family: 'Segoe UI', system-ui, sans-serif; font-size: .88rem; }
.finding .where { font-family: Consolas, monospace; font-size: .8rem; color: #3e4c59; }
.finding pre { background: #f0ede4; border: 1px solid #e0d9c7; padding: .5rem .7rem;
               overflow-x: auto; font-size: .78rem; margin: .5rem 0; }
.remedy { border-left: 3px solid #2d6a4f; padding-left: .7rem; color: #2d6a4f; }
footer.method { margin-top: 3rem; font-size: .82rem; color: #52606d;
                border-top: 2px solid #c9bfa8; padding-top: 1rem; }
ul.warnings { font-size: .8rem; color: #616e7c; }
"""

_LIMITATIONS = (
    "Stowscan is offline and static by design. Offline means registry-metadata "
    "signals (maintainer changes, publish timestamps, download counts) are out "
    "of scope. Static means the obfuscation arms race favors attackers over "
    "time. The heuristics here are probabilistic: findings carry confidence "
    "marks precisely because false positives exist, and low-confidence rows "
    "should be verified, not acted on blindly. A clean scan is evidence, not "
    "proof. Stowscan complements CVE/SCA scanners; it does not replace them."
)


def _headline(report: Report) -> str:
    if report.coverage == "none":
        return (
            "Nothing was analyzed: no supported manifest, lockfile or configuration "
            "was found. This is not a clean result."
        )
    if not report.assessments:
        return "No supply-chain findings. A clean scan is evidence, not proof."
    top = min(report.assessments, key=lambda a: (int(a.priority), a.sort_key()))
    if top.priority == Priority.P0:
        count = report.priority_counts()["P0"]
        return (
            f"{count} at P0, starting with '{top.package.name}' — {top.justification}. "
            "Investigate before any install."
        )
    return (
        f"Highest priority is {top.priority}: '{top.package.name}' — "
        f"{top.justification}."
    )


def emit(report: Report) -> str:
    e = escape
    counts = report.priority_counts()
    rules_by_pkg: dict[tuple, list] = {}
    for f in report.findings:
        rules_by_pkg.setdefault(f.package.sort_key(), []).append(f)

    parts: list[str] = []
    parts.append(
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        # The report needs no script, image or request, so the browser may refuse them all.
        "<meta http-equiv='Content-Security-Policy' "
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>Stowscan report — {e(report.target)}</title>"
        f"<style>{_CSS}</style></head><body>"
    )
    parts.append(
        "<header class='band'><div class='inner'>"
        "<h1>Stowscan — supply-chain integrity report</h1>"
        f"<div class='meta'>target: {e(report.target)} &middot; "
        f"generated: {e(report.generated_at)} &middot; "
        f"stowscan v{e(report.tool_version)} &middot; "
        f"ecosystems: {e(', '.join(report.ecosystems_scanned) or 'none detected')}</div>"
        "</div></header><main>"
    )

    # Executive band
    score = "n/a" if report.coverage == "none" else str(report.project_score)
    parts.append("<h2>Executive summary</h2><div class='scorecard'>")
    parts.append(
        f"<div class='score'><div class='big'>{score}</div>"
        "<div class='label'>Integrity score /100</div></div>"
    )
    for p in ("P0", "P1", "P2", "P3"):
        parts.append(
            f"<div class='score'><div class='big'>{counts[p]}</div>"
            f"<div class='label'>{p} packages</div></div>"
        )
    parts.append("</div>")
    parts.append(f"<div class='headline'>{e(_headline(report))}</div>")
    parts.append(
        f"<p class='meta'>Score formula: {e(report.score_formula or 'n/a')}</p>"
    )

    if report.gaps:
        parts.append("<h2>Not covered by this scan</h2><ul class='warnings'>")
        parts += [f"<li>{e(gap)}</li>" for gap in report.gaps]
        parts.append("</ul>")

    # Priority table
    parts.append("<h2>Findings by package</h2>")
    if report.assessments:
        parts.append(
            "<div class='tablewrap'><table><thead><tr><th>Priority</th><th>Package</th>"
            "<th>Ecosystem</th><th>Rules fired</th><th>Severity</th>"
            "<th>Confidence</th><th>Why</th></tr></thead><tbody>"
        )
        for a in report.assessments:
            fired = sorted({f.rule_id for f in rules_by_pkg.get(a.package.sort_key(), [])})
            pr = str(a.priority)
            parts.append(
                "<tr>"
                f"<td><span class='badge {pr.lower()}'>{pr}</span></td>"
                f"<td>{e(a.package.name)}</td>"
                f"<td>{e(a.package.ecosystem)}</td>"
                f"<td>{e(', '.join(fired))}"
                + (f" (escalation: {e(', '.join(a.escalations))})" if a.escalations else "")
                + "</td>"
                f"<td class='sev-{a.max_severity}'>{a.max_severity}</td>"
                f"<td class='conf-{a.max_confidence}'>{a.max_confidence}</td>"
                f"<td>{e(a.justification)}</td>"
                "</tr>"
            )
        parts.append("</tbody></table></div>")
    else:
        parts.append("<p>No packages with findings.</p>")

    if report.ai_review:
        parts.append("<h2>AI review</h2>")
        for n in report.ai_review.notes:
            parts.append(f"<div class='finding'><strong>{e(n.package)}</strong> &middot; {e(n.verdict)}")
            parts += [f"<p>{e(text)}</p>" for text in (n.what, n.why, n.next_step) if text]
            parts.append("</div>")
        parts.append(f"<p class='meta'>{e(ai_disclaimer(report.ai_review))}</p>")

    # Per-ecosystem breakdown
    parts.append("<h2>Per-ecosystem breakdown</h2>")
    eco_counts: dict[str, dict[str, int]] = {}
    eco_worst: dict[str, Priority] = {}
    for a in report.assessments:
        eco = a.package.ecosystem
        eco_counts.setdefault(eco, {"P0": 0, "P1": 0, "P2": 0, "P3": 0})
        eco_counts[eco][str(a.priority)] += 1
        if eco not in eco_worst or a.priority < eco_worst[eco]:
            eco_worst[eco] = a.priority
    if eco_counts:
        parts.append(
            "<div class='tablewrap'><table><thead><tr><th>Ecosystem</th><th>P0</th><th>P1</th>"
            "<th>P2</th><th>P3</th><th>Worst</th></tr></thead><tbody>"
        )
        for eco in sorted(eco_counts):
            c = eco_counts[eco]
            worst = str(eco_worst[eco])
            parts.append(
                f"<tr><td>{e(eco)}</td><td>{c['P0']}</td><td>{c['P1']}</td>"
                f"<td>{c['P2']}</td><td>{c['P3']}</td>"
                f"<td><span class='badge {worst.lower()}'>{worst}</span></td></tr>"
            )
        parts.append("</tbody></table></div>")
    else:
        parts.append("<p>No findings in any scanned ecosystem.</p>")

    # Full findings grouped by priority
    parts.append("<h2>Full findings</h2>")
    if report.findings:
        prio_of = {a.package.sort_key(): a.priority for a in report.assessments}
        for want in (Priority.P0, Priority.P1, Priority.P2, Priority.P3):
            group = [
                f
                for f in report.findings
                if prio_of.get(f.package.sort_key()) == want
            ]
            if not group:
                continue
            parts.append(f"<h3><span class='badge {str(want).lower()}'>{want}</span></h3>")
            for f in group:
                where = f.evidence.file_path + (
                    f":{f.evidence.line}" if f.evidence.line else ""
                )
                parts.append(
                    "<div class='finding'>"
                    f"<strong>{e(f.rule_id)}</strong> &middot; "
                    f"<span class='sev-{f.severity}'>{f.severity}</span> &middot; "
                    f"<span class='conf-{f.confidence}'>{f.confidence} confidence</span> "
                    f"&middot; <em>{e(f.package.name)}</em> ({e(f.package.ecosystem)})"
                    f"<div class='where'>{e(where)}</div>"
                    f"<p>{e(f.message)}</p>"
                    + (f"<pre>{e(f.evidence.snippet)}</pre>" if f.evidence.snippet else "")
                    + f"<p class='remedy'>{e(f.remediation)}</p>"
                    "</div>"
                )
    else:
        parts.append("<p>None.</p>")

    if report.warnings:
        parts.append("<h2>Scan warnings</h2><ul class='warnings'>")
        for w in report.warnings:
            parts.append(f"<li>{e(w)}</li>")
        parts.append("</ul>")

    parts.append(
        "<footer class='method'><h2>Methodology &amp; limitations</h2>"
        "<p>Rules: R1 typosquatting (edit distance vs a bundled popularity "
        "corpus), R2 dependency confusion, R3 install-time behavior analysis "
        "(B1&ndash;B9, static only), R4 lockfile integrity, R5 structural "
        "signals, R6 known-malicious packages, R7 files that run when the "
        "project is opened, R8 workflow mistakes, R9 install policy. Priorities derive deterministically from severity, "
        "confidence and cross-rule corroboration; combination escalations "
        "(e.g. network + environment harvesting in one install script) "
        "resolve first.</p>"
        f"<p>{e(_LIMITATIONS)}</p>"
        f"<p class='meta'>Score formula: {e(report.score_formula or 'n/a')}</p>"
        "</footer></main></body></html>"
    )
    return "".join(parts) + "\n"
