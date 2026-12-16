"""Per-ecosystem fixture tests: exact rule firings, confidence, severity on
the inert fixtures. False negatives on fixtures are not acceptable."""

from __future__ import annotations

from stowscan.core.models import Priority, Severity
from tests.conftest import run_scan


def rules_for(report, package_substr):
    return sorted(
        f.rule_id
        for f in report.findings
        if package_substr in f.package.name
    )


def priority_of(report, package_substr):
    for a in report.assessments:
        if package_substr in a.package.name:
            return a.priority
    return None


# --- npm --------------------------------------------------------------------


def test_npm_b1_b2_escalates_to_critical():
    r = run_scan("npm-project", internal_prefix=("mycorp-",))
    a = next(a for a in r.assessments if a.package.name == "example-fixture-app")
    assert a.priority == Priority.P0
    assert a.max_severity == Severity.CRITICAL
    assert "R3-B7" in a.escalations
    assert "R3-B1" in rules_for(r, "example-fixture-app")
    assert "R3-B2" in rules_for(r, "example-fixture-app")


def test_npm_decoded_payload_magic_byte_fires():
    r = run_scan("npm-project", internal_prefix=("mycorp-",))
    b5 = [
        f
        for f in r.findings
        if f.rule_id == "R3-B5" and "example-fixture-app" in f.package.name
    ]
    assert b5, "decoded ELF-magic payload (B5) not detected"
    assert b5[0].confidence.name == "HIGH"
    assert "ELF" in b5[0].message


def test_npm_typosquat_expresz_is_high():
    r = run_scan("npm-project", internal_prefix=("mycorp-",))
    hits = [f for f in r.findings if f.rule_id == "R1" and f.package.name == "expresz"]
    assert len(hits) == 1
    assert hits[0].confidence.name == "HIGH"
    assert "express" in hits[0].remediation


def test_npm_confusion_with_prefix_is_p0():
    r = run_scan("npm-project", internal_prefix=("mycorp-",))
    assert "R2" in rules_for(r, "mycorp-auth")
    assert priority_of(r, "mycorp-auth") == Priority.P0


def test_npm_confusion_absent_without_prefix():
    r = run_scan("npm-project")  # no --internal-prefix
    assert "R2" not in rules_for(r, "mycorp-auth")


def test_npm_lockfile_registry_and_hash():
    r = run_scan("npm-project", internal_prefix=("mycorp-",))
    express_rules = rules_for(r, "express")
    assert "R4-REGISTRY" in express_rules  # http + IP-literal
    assert "R4-HASH" in express_rules  # sha1 downgrade


def test_npm_drift_declared_not_locked():
    r = run_scan("npm-project", internal_prefix=("mycorp-",))
    assert "R4-DRIFT" in rules_for(r, "left-pad")


def test_npm_structural_version_anomaly():
    r = run_scan("npm-project", internal_prefix=("mycorp-",))
    assert "R5-VERSION" in rules_for(r, "ghost-package")


# --- pypi -------------------------------------------------------------------


def test_pypi_setup_py_behavior_escalates():
    r = run_scan("pypi-project", internal_prefix=("internal-",))
    a = next(a for a in r.assessments if "setup.py" in a.package.name)
    assert a.priority == Priority.P0
    assert "R3-B7" in a.escalations
    fired = {f.rule_id for f in r.findings if "setup.py" in f.package.name}
    assert {"R3-B1", "R3-B2"} <= fired
    assert "R3-CMD" in fired  # cmdclass override (AST)
    assert "R3-B4" in fired  # large base64 literal


def test_pypi_typosquat_reqeusts():
    r = run_scan("pypi-project", internal_prefix=("internal-",))
    assert "R1" in rules_for(r, "reqeusts")


def test_pypi_confusion_internal_billing():
    r = run_scan("pypi-project", internal_prefix=("internal-",))
    assert "R2" in rules_for(r, "internal-billing")
    assert priority_of(r, "internal-billing") == Priority.P0


def test_pypi_registry_http_mirror():
    r = run_scan("pypi-project", internal_prefix=("internal-",))
    assert "R4-REGISTRY" in rules_for(r, "flask")


# --- go ---------------------------------------------------------------------


def test_go_typosquat_module_path():
    r = run_scan("go-project")
    assert any(
        f.rule_id == "R1" and "gin-gonig" in f.package.name for f in r.findings
    )


def test_go_malformed_gosum_is_low_finding_not_crash():
    r = run_scan("go-project")
    assert any(f.rule_id == "R0" for f in r.findings)


def test_go_no_behavioral_rules():
    # Go has no install hooks; behavioral rules must never fire on a go fixture.
    r = run_scan("go-project")
    assert not any(f.rule_id.startswith("R3-B") for f in r.findings)


# --- cargo ------------------------------------------------------------------


def test_cargo_build_rs_b1_b3_escalates():
    r = run_scan("cargo-project", internal_prefix=("internal-",))
    a = next(a for a in r.assessments if a.package.name == "example-fixture-crate")
    assert a.priority == Priority.P0
    assert "R3-B7" in a.escalations
    fired = rules_for(r, "example-fixture-crate")
    assert "R3-B1" in fired
    assert "R3-B3" in fired


def test_cargo_typosquat_serdde():
    r = run_scan("cargo-project", internal_prefix=("internal-",))
    assert "R1" in rules_for(r, "serdde")


def test_cargo_registry_and_hash():
    r = run_scan("cargo-project", internal_prefix=("internal-",))
    fired = rules_for(r, "internal-secrets")
    assert "R4-REGISTRY" in fired  # non-standard mirror
    assert "R4-HASH" in fired  # missing checksum


# --- clean ------------------------------------------------------------------


def test_clean_project_scores_high_no_findings():
    r = run_scan("clean-project", internal_prefix=("mycorp-",))
    above_info = [f for f in r.findings if f.severity > Severity.INFO]
    assert above_info == [], [f.rule_id + ":" + f.package.name for f in above_info]
    assert r.project_score == 100
    assert r.priority_counts() == {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
