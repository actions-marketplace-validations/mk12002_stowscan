"""SARIF 2.1.0 emitter: one reportingDescriptor per detection rule, one
result per finding, physical locations. CI code-scanning ready."""

from __future__ import annotations

import json

from stowscan.core.models import Report, Severity

_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def _rules_block() -> list[dict]:
    from stowscan.rules import rule_catalog

    rules: list[dict] = []
    for entry in rule_catalog():
        rules.append(
            {
                "id": entry["id"],
                "name": entry["name"].replace(" ", ""),
                "shortDescription": {"text": entry["name"]},
                "fullDescription": {
                    "text": f"{entry['description']} False positives: {entry['fp_note']}"
                },
            }
        )
    rules.sort(key=lambda r: str(r["id"]))
    return rules


def to_dict(report: Report) -> dict:
    rules = _rules_block()
    rule_index = {r["id"]: i for i, r in enumerate(rules)}
    results = []
    for f in report.findings:
        result: dict = {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {
                "text": (
                    f"[{f.severity}/{f.confidence} confidence] {f.message}. "
                    f"Remediation: {f.remediation}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.evidence.file_path or "unknown",
                            "uriBaseId": "SRCROOT",
                        },
                        **(
                            {"region": {"startLine": f.evidence.line}}
                            if f.evidence.line > 0
                            else {}
                        ),
                    }
                }
            ],
            "partialFingerprints": {"stowscanFingerprint/v1": f.identity()},
            "properties": {
                "package": f.package.name,
                "ecosystem": f.package.ecosystem,
                "confidence": str(f.confidence),
                "severity": str(f.severity),
            },
        }
        if f.rule_id in rule_index:
            result["ruleIndex"] = rule_index[f.rule_id]
        results.append(result)

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "stowscan",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/mk12002/stowscan",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "note", "message": {"text": f"not covered: {gap}"}}
                            for gap in report.gaps
                        ],
                    }
                ],
                "originalUriBaseIds": {"SRCROOT": {"uri": "file:///"}},
                "results": results,
                "properties": {
                    "projectScore": None if report.coverage == "none" else report.project_score,
                    "coverage": report.coverage,
                    "generatedAt": report.generated_at,
                },
            }
        ],
    }


def emit(report: Report) -> str:
    return json.dumps(to_dict(report), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
