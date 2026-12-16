"""Risk-model truth table (Appendix B). This test IS the specification for
core/risk.py — every (rule combination -> expected priority) row is asserted."""

from __future__ import annotations

import pytest

from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    PackageRef,
    Priority,
    Severity,
)
from stowscan.core.risk import SCORE_FORMULA, assess, project_score


def pkg(name: str = "p") -> PackageRef:
    return PackageRef(name=name, normalized=name, ecosystem="npm")


def finding(
    rule_id: str,
    severity: Severity,
    confidence: Confidence,
    file_path: str = "hook.js",
    line: int = 1,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        package=pkg(),
        evidence=Evidence(file_path=file_path, line=line, snippet="x"),
        confidence=confidence,
        severity=severity,
        message="m",
        remediation="r",
    )


# --- Appendix B rows --------------------------------------------------------


def test_b1_b2_same_script_is_p0():
    findings = [
        finding("R3-B1", Severity.MEDIUM, Confidence.MEDIUM),
        finding("R3-B2", Severity.MEDIUM, Confidence.MEDIUM),
    ]
    a = assess(pkg(), findings)
    assert a.priority == Priority.P0
    assert a.max_severity == Severity.CRITICAL
    assert "R3-B7" in a.escalations


def test_b1_b3_same_script_is_p0():
    findings = [
        finding("R3-B1", Severity.MEDIUM, Confidence.MEDIUM),
        finding("R3-B3", Severity.HIGH, Confidence.HIGH),
    ]
    a = assess(pkg(), findings)
    assert a.priority == Priority.P0
    assert "R3-B7" in a.escalations


def test_b1_b2_in_different_scripts_does_not_escalate():
    # The combination must be in the SAME script; split across files it is not
    # the exfiltration shape.
    findings = [
        finding("R3-B1", Severity.MEDIUM, Confidence.MEDIUM, file_path="a.js"),
        finding("R3-B2", Severity.MEDIUM, Confidence.MEDIUM, file_path="b.js"),
    ]
    a = assess(pkg(), findings)
    assert a.priority == Priority.P1  # two independent MEDIUMs corroborate
    assert not a.escalations


def test_b3_alone_high_conf_is_p0():
    a = assess(pkg(), [finding("R3-B3", Severity.HIGH, Confidence.HIGH)])
    assert a.priority == Priority.P0


def test_b5_alone_high_conf_is_p0():
    a = assess(pkg(), [finding("R3-B5", Severity.HIGH, Confidence.HIGH)])
    assert a.priority == Priority.P0


def test_b6_alone_high_conf_is_p0():
    a = assess(pkg(), [finding("R3-B6", Severity.HIGH, Confidence.HIGH)])
    assert a.priority == Priority.P0


def test_typosquat_high_plus_behavior_is_p0():
    findings = [
        finding("R1", Severity.HIGH, Confidence.HIGH, file_path="pkg.json", line=0),
        finding("R3-B1", Severity.MEDIUM, Confidence.MEDIUM),
    ]
    a = assess(pkg(), findings)
    assert a.priority == Priority.P0
    assert "R1+R3" in a.escalations


def test_confusion_explicit_prefix_is_p0():
    a = assess(pkg(), [finding("R2", Severity.HIGH, Confidence.HIGH)])
    assert a.priority == Priority.P0


def test_drift_plus_registry_swap_is_p1():
    findings = [
        finding("R4-DRIFT", Severity.MEDIUM, Confidence.MEDIUM),
        finding("R4-REGISTRY", Severity.HIGH, Confidence.MEDIUM),
    ]
    a = assess(pkg(), findings)
    assert a.priority == Priority.P1


def test_obfuscation_alone_high_conf_is_p1():
    a = assess(pkg(), [finding("R3-B4", Severity.HIGH, Confidence.HIGH)])
    assert a.priority == Priority.P1


def test_typosquat_high_conf_no_behavior_is_p1():
    a = assess(
        pkg(),
        [finding("R1", Severity.HIGH, Confidence.HIGH, file_path="pkg.json", line=0)],
    )
    assert a.priority == Priority.P1


def test_two_independent_mediums_is_p1():
    findings = [
        finding("R1", Severity.MEDIUM, Confidence.MEDIUM, file_path="pkg.json", line=0),
        finding("R4-DRIFT", Severity.MEDIUM, Confidence.MEDIUM),
    ]
    a = assess(pkg(), findings)
    assert a.priority == Priority.P1
    assert a.corroborating_rules == 2


def test_isolated_low_confidence_high_is_p2():
    # Severity high but evidence weak (single LOW-confidence HIGH, not a
    # P0-alone rule) -> verify, don't block.
    a = assess(pkg(), [finding("R3-B4", Severity.HIGH, Confidence.LOW)])
    assert a.priority == Priority.P2


def test_two_mediums_beat_one_low_confidence_high():
    """The headline calibration property from the spec."""
    two_mediums = assess(
        pkg(),
        [
            finding("R1", Severity.MEDIUM, Confidence.MEDIUM, file_path="a", line=0),
            finding("R4-DRIFT", Severity.MEDIUM, Confidence.MEDIUM, file_path="b"),
        ],
    )
    one_weak_high = assess(pkg(), [finding("R3-B4", Severity.HIGH, Confidence.LOW)])
    assert two_mediums.priority < one_weak_high.priority  # P1 < P2 (more urgent)


def test_hash_downgrade_alone_is_p2():
    a = assess(pkg(), [finding("R4-HASH", Severity.MEDIUM, Confidence.MEDIUM)])
    assert a.priority == Priority.P2


def test_structural_anomaly_alone_is_p3():
    a = assess(pkg(), [finding("R5-VERSION", Severity.LOW, Confidence.LOW)])
    assert a.priority == Priority.P3


def test_malformed_manifest_low_is_p3():
    a = assess(pkg(), [finding("R0", Severity.LOW, Confidence.LOW, line=0)])
    assert a.priority == Priority.P3


# --- Project score ----------------------------------------------------------


def test_project_score_clean_is_100():
    assert project_score([]) == 100


def test_project_score_penalties():
    p0 = assess(pkg("a"), [finding("R3-B3", Severity.HIGH, Confidence.HIGH)])
    assert p0.priority == Priority.P0
    assert project_score([p0]) == 60  # 100 - 40


def test_project_score_floors_at_zero():
    p0s = [
        assess(pkg(f"a{i}"), [finding("R3-B3", Severity.HIGH, Confidence.HIGH)])
        for i in range(5)
    ]
    assert project_score(p0s) == 0


def test_score_formula_is_documented():
    assert "40" in SCORE_FORMULA and "P0" in SCORE_FORMULA


def test_assess_requires_findings():
    with pytest.raises(ValueError):
        assess(pkg(), [])
