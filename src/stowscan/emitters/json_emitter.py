"""Canonical JSON emitter. Deterministic: sorted keys, stable finding order
(applied by Report.finalize), LF newlines, trailing newline."""

from __future__ import annotations

import json
from dataclasses import asdict

from stowscan.core.models import Finding, Report, RiskAssessment


def _finding_dict(f: Finding) -> dict:
    return {
        "fingerprint": f.fingerprint(),
        "rule_id": f.rule_id,
        "package": {
            "name": f.package.name,
            "normalized": f.package.normalized,
            "ecosystem": f.package.ecosystem,
            "version": f.package.version,
            "alias": f.package.alias,
            "declared_in": f.package.declared_in,
            "resolved_from": f.package.resolved_from,
        },
        "evidence": {
            "file": f.evidence.file_path,
            "line": f.evidence.line,
            "snippet": f.evidence.snippet,
        },
        "confidence": str(f.confidence),
        "severity": str(f.severity),
        "message": f.message,
        "remediation": f.remediation,
    }


def _assessment_dict(a: RiskAssessment) -> dict:
    return {
        "package": {
            "name": a.package.name,
            "normalized": a.package.normalized,
            "ecosystem": a.package.ecosystem,
        },
        "priority": str(a.priority),
        "max_severity": str(a.max_severity),
        "max_confidence": str(a.max_confidence),
        "corroborating_rules": a.corroborating_rules,
        "escalations": list(a.escalations),
        "justification": a.justification,
    }


def to_dict(report: Report) -> dict:
    data = {
        "schema_version": 2,
        "tool": {"name": "stowscan", "version": report.tool_version},
        "target": report.target,
        "generated_at": report.generated_at,
        "ecosystems_scanned": report.ecosystems_scanned,
        "coverage": {"status": report.coverage, "gaps": report.gaps},
        # null, not 100, when there was nothing to read
        "project_score": None if report.coverage == "none" else report.project_score,
        "score_formula": report.score_formula,
        "summary": {
            "priority_counts": report.priority_counts(),
            "finding_count": len(report.findings),
            "package_count": len(report.assessments),
            **report.stats,
        },
        "assessments": [_assessment_dict(a) for a in report.assessments],
        "findings": [_finding_dict(f) for f in report.findings],
        "warnings": report.warnings,
    }
    if report.changes is not None:
        data["changes"] = [
            {"ecosystem": c.ecosystem, "name": c.name, "kind": c.kind, "before": c.before, "after": c.after}
            for c in report.changes
        ]
    if report.ai_review is not None:
        data["ai_review"] = asdict(report.ai_review)
    return data


def emit(report: Report) -> str:
    return json.dumps(to_dict(report), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
