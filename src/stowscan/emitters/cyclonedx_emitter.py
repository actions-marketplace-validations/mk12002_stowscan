"""CycloneDX 1.6 emitter: the packages a scan saw, for tools that keep an inventory.

Exact versions come from lockfiles and installed folders. A package that is
only declared, with a range, is listed without a version. Findings travel as
properties; they are suspicions, so they do not become `vulnerabilities`.
"""

from __future__ import annotations

import json
import uuid
from urllib.parse import quote

from stowscan.core.models import PackageRef, Report

_PURL_TYPES = {"npm": "npm", "pypi": "pypi", "go": "golang", "cargo": "cargo"}


def purl(ref: PackageRef) -> str:
    """The package URL, or "" when the package does not come from a registry."""
    kind = _PURL_TYPES.get(ref.ecosystem)
    if not kind or ref.source or ref.name.startswith("<"):
        return ""
    name = ref.normalized if ref.ecosystem == "pypi" else ref.name
    path = "/".join(quote(part, safe="") for part in name.split("/"))
    return f"pkg:{kind}/{path}" + (f"@{quote(ref.version, safe='')}" if ref.version else "")


def _component(ref: PackageRef, priority: str, rules: list[str]) -> dict:
    link = purl(ref)
    properties = [("stowscan:ecosystem", ref.ecosystem), ("stowscan:found-in", ref.declared_in)]
    if ref.source:
        properties.append(("stowscan:source", ref.resolved_from or ref.source))
    if priority:
        properties.append(("stowscan:priority", priority))
    properties += [("stowscan:rule", rule) for rule in rules]
    entry: dict = {
        "type": "library",
        "bom-ref": link or f"{ref.ecosystem}:{ref.name}:{ref.version}:{ref.resolved_from}",
        "name": ref.name,
        "properties": [{"name": k, "value": v} for k, v in properties if v],
    }
    if ref.version:
        entry["version"] = ref.version
    if link:
        entry["purl"] = link
    return entry


def to_dict(report: Report) -> dict:
    priorities = {(a.package.ecosystem, a.package.normalized): str(a.priority) for a in report.assessments}
    rules: dict[tuple[str, str], set[str]] = {}
    for f in report.findings:
        rules.setdefault((f.package.ecosystem, f.package.normalized), set()).add(f.rule_id)
    components: dict[str, dict] = {}
    for ref in report.packages:
        key = (ref.ecosystem, ref.normalized)
        entry = _component(ref, priorities.get(key, ""), sorted(rules.get(key, ())))
        components.setdefault(entry["bom-ref"], entry)
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"{report.target}\n{report.generated_at}\n{sorted(components)}")
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "tools": {
                "components": [{"type": "application", "name": "stowscan", "version": report.tool_version}]
            },
            "component": {"type": "application", "name": report.target, "bom-ref": "project"},
            "properties": [
                {"name": "stowscan:coverage", "value": report.coverage},
                *({"name": "stowscan:not-covered", "value": gap} for gap in report.gaps),
            ],
        },
        "components": [components[ref] for ref in sorted(components)],
    }


def emit(report: Report) -> str:
    return json.dumps(to_dict(report), indent=2, ensure_ascii=False) + "\n"
