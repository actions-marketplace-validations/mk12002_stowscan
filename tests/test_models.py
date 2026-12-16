"""Model determinism: shuffle-then-finalize yields a stable order."""

from __future__ import annotations

import random

from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    PackageRef,
    Report,
    Severity,
)
from stowscan.core.risk import apply_risk_model


def _finding(name: str, rule: str) -> Finding:
    ref = PackageRef(name=name, normalized=name, ecosystem="npm")
    return Finding(
        rule_id=rule,
        package=ref,
        evidence=Evidence(file_path=f"{name}.json", line=0, snippet="x"),
        confidence=Confidence.MEDIUM,
        severity=Severity.MEDIUM,
        message="m",
        remediation="r",
    )


def _build_report(findings):
    r = Report(tool_version="0", target="t", generated_at="FIXED")
    r.findings = list(findings)
    apply_risk_model(r)
    r.finalize()
    return r


def test_finalize_is_order_independent():
    base = [
        _finding("bbb", "R1"),
        _finding("aaa", "R4-DRIFT"),
        _finding("aaa", "R1"),
        _finding("ccc", "R5-VERSION"),
    ]
    orders = []
    for _ in range(5):
        shuffled = base[:]
        random.shuffle(shuffled)
        r = _build_report(shuffled)
        orders.append([(f.package.name, f.rule_id) for f in r.findings])
    assert all(o == orders[0] for o in orders)


def test_priority_counts():
    r = _build_report([_finding("aaa", "R1"), _finding("bbb", "R1")])
    counts = r.priority_counts()
    assert sum(counts.values()) == 2
