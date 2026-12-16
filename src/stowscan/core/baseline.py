"""Baseline suppression (VEX-lite).

A baseline is a JSON file listing finding fingerprints a team has reviewed and
consciously accepted, so CI stays intentionally green without lowering the
gate for *new* findings. The accepted findings are recorded, not deleted, and
each carries a human reason.

A fingerprint covers the content that was reviewed. Accepting an install hook
accepts that hook, so if the script changes, the finding comes back.

Format (stowscan can generate it with `scan --write-baseline PATH`):

    {
      "version": 2,
      "suppressions": [
        {"fingerprint": "ab12...", "rule_id": "R1", "package": "expresz",
         "reason": "reviewed 2026-07-18: internal fork, provenance confirmed"}
      ]
    }
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from stowscan.core.models import Finding, Report

BASELINE_VERSION = 2


@dataclass
class Baseline:
    fingerprints: set[str] = field(default_factory=set)
    reasons: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def is_suppressed(self, finding: Finding) -> bool:
        return finding.fingerprint() in self.fingerprints


def load_baseline(path: str | Path) -> Baseline:
    """Load a baseline file. A missing, malformed or outdated file suppresses
    nothing and says so: a broken baseline must never hide findings."""
    p = Path(path)
    b = Baseline()
    if not p.is_file():
        b.warnings.append(f"baseline {p} not found; nothing is suppressed")
        return b
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("top level is not an object")
    except (OSError, RecursionError, ValueError):
        b.warnings.append(f"baseline {p} is not valid JSON; nothing is suppressed")
        return b
    if data.get("version") != BASELINE_VERSION:
        b.warnings.append(
            f"baseline {p} uses format {data.get('version')!r}, which did not track "
            "script contents; nothing is suppressed. Regenerate it with --write-baseline"
        )
        return b
    entries = data.get("suppressions")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        fp = str(entry.get("fingerprint", ""))
        if fp:
            b.fingerprints.add(fp)
            b.reasons[fp] = str(entry.get("reason", ""))
    return b


def apply_baseline(report: Report, baseline: Baseline) -> int:
    """Remove suppressed findings from the report in place and return the count
    removed. Re-runs the risk model so priorities/score reflect the remainder.
    """
    from stowscan.core.risk import apply_risk_model

    report.warnings.extend(baseline.warnings)
    before = len(report.findings)
    kept = [f for f in report.findings if not baseline.is_suppressed(f)]
    removed = before - len(kept)
    if removed:
        report.findings = kept
        apply_risk_model(report)
        report.warnings.append(
            f"baseline: suppressed {removed} previously-accepted finding(s)"
        )
    report.finalize()
    return removed


def serialize_baseline(report: Report) -> str:
    """Produce a baseline file that suppresses every current finding, each
    annotated with a placeholder reason for a human to fill in."""
    seen: set[str] = set()
    suppressions = []
    for f in report.findings:
        fp = f.fingerprint()
        if fp in seen:
            continue
        seen.add(fp)
        suppressions.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "package": f.package.name,
                "ecosystem": f.package.ecosystem,
                "file": f.evidence.file_path,
                "reason": "TODO: record why this finding is accepted",
            }
        )
    suppressions.sort(key=lambda s: (s["rule_id"], s["ecosystem"], s["package"], s["fingerprint"]))
    return json.dumps(
        {"version": BASELINE_VERSION, "suppressions": suppressions},
        indent=2,
        sort_keys=True,
    ) + "\n"
