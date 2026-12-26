"""Risk model: severity + confidence + corroboration -> priority; project score.

The full (rule combination -> expected priority) truth table lives in
tests/test_risk.py and is the specification for this module. Calibration is
the product: a single ambiguous signal must not outrank two corroborating
ones, and combination escalations resolve before anything else.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from stowscan.core.models import (
    Confidence,
    Finding,
    PackageRef,
    Priority,
    Report,
    RiskAssessment,
    Severity,
)

# ---------------------------------------------------------------------------
# Combination escalations (first-class, resolved before priority mapping)
# ---------------------------------------------------------------------------

# Behavioral pairs: any two of B1/B2/B3 co-occurring in the SAME install
# script escalate to CRITICAL. This is the R3-B7 mechanism: single signals
# are often innocent (telemetry, legitimate build downloads); the pair is
# where the detection value lives.
# A drop point (B9) is network access too, and the more telling kind: there,
# naming the machine (B8) is enough.
_B7_MEMBERS = {"R3-B1", "R3-B2", "R3-B3", "R3-B9"}
_NETWORK = {"R3-B1", "R3-B9"}
_HOSTILE_UPDATE = {"U-HIDDEN", "U-SECRET", "U-DROP", "U-SHELL", "U-PUBLISH"}

# Cross-rule pair: a typosquatted name that ALSO exhibits install-time
# behavior on the same package is near-certain malice.
_R1_PLUS_R3 = ("R1", "R3-")

# Rules whose isolated HIGH-severity/HIGH-confidence firing is enough for P0:
# credential access, payload drop, persistence at install, and explicit
# (user-configured) dependency confusion.
_P0_ALONE_RULES = {"R3-B3", "R3-B5", "R3-B6", "R2", "R4-MISMATCH", "R6"}


@dataclass(frozen=True)
class Escalation:
    name: str
    rule_ids: tuple[str, ...]
    reason: str


def find_escalations(findings: list[Finding]) -> list[Escalation]:
    """Return the combination escalations triggered by this package's findings."""
    escalations: list[Escalation] = []

    # R3-B7: two or more of B1/B2/B3 in the same script file.
    by_file: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        if f.rule_id in _B7_MEMBERS or f.rule_id == "R3-B8":
            by_file[f.evidence.file_path].add(f.rule_id)
    for file_path in sorted(by_file):
        rules = by_file[file_path]
        if "R3-B9" not in rules:
            rules = rules - {"R3-B8"}
        if len(rules) >= 2 and not rules <= _NETWORK:
            escalations.append(
                Escalation(
                    name="R3-B7",
                    rule_ids=tuple(sorted(rules)),
                    reason=(
                        f"install script {file_path} combines "
                        f"{' + '.join(sorted(rules))}; the combination of these "
                        "behaviors in one install hook is the classic "
                        "exfiltration shape"
                    ),
                )
            )

    # R1 + any R3: squatted name that also acts at install time.
    # Weak resemblances do not count: `node-sass` is one affix from `sass`.
    rule_ids = {f.rule_id for f in findings if f.confidence >= Confidence.MEDIUM}
    if "R1" in rule_ids and any(r.startswith("R3-") for r in rule_ids):
        r3 = sorted(r for r in rule_ids if r.startswith("R3-"))
        escalations.append(
            Escalation(
                name="R1+R3",
                rule_ids=tuple(["R1", *r3]),
                reason=(
                    "package name resembles a popular package AND its install "
                    "hook shows suspicious behavior; corroboration across "
                    "independent rules"
                ),
            )
        )

    # A release that suddenly runs code at install, and that code hides, steals or takes over.
    updated = {f.rule_id for f in findings if f.severity >= Severity.HIGH and f.rule_id.startswith("U-")}
    if "U-INSTALL" in updated and (hostile := sorted(updated & _HOSTILE_UPDATE)):
        escalations.append(
            Escalation(
                name="U-HIJACK",
                rule_ids=("U-INSTALL", *hostile),
                reason=(
                    f"this release starts to run code at install and brings {' + '.join(hostile)}; "
                    "packages taken over by an attacker change in this way"
                ),
            )
        )
    return escalations


# ---------------------------------------------------------------------------
# Per-package assessment
# ---------------------------------------------------------------------------


def assess(package: PackageRef, findings: list[Finding]) -> RiskAssessment:
    """Deterministic priority from (max severity, confidence, corroboration).

    Precedence (matches the Appendix B truth table):
      1. Combination escalations -> effective CRITICAL -> P0.
      2. Any literal CRITICAL finding -> P0.
      3. HIGH severity: P0 if a P0-alone rule fired at HIGH confidence;
         else P1 at MEDIUM+ confidence or with corroboration;
         else P2 (isolated LOW-confidence HIGH: verify, don't block).
      4. MEDIUM severity: P1 when two independent rules corroborate
         (two MEDIUMs beat one low-confidence HIGH); else P2.
      5. LOW severity: P3. INFO alone: P3 (informational floor).
    """
    if not findings:
        raise ValueError("assess() requires at least one finding")

    escalations = find_escalations(findings)
    max_sev = max(f.severity for f in findings)
    max_conf = max(f.confidence for f in findings)
    # Corroboration counts DISTINCT rules at MEDIUM+ severity.
    corroborating = len({f.rule_id for f in findings if f.severity >= Severity.MEDIUM})

    effective_sev = Severity.CRITICAL if escalations else max_sev

    if effective_sev >= Severity.CRITICAL:
        priority = Priority.P0
        why = (
            escalations[0].reason
            if escalations
            else "a rule fired at CRITICAL severity"
        )
    elif effective_sev == Severity.HIGH:
        p0_alone = any(
            f.severity == Severity.HIGH
            and f.confidence == Confidence.HIGH
            and f.rule_id in _P0_ALONE_RULES
            for f in findings
        )
        high_confidences = [
            f.confidence for f in findings if f.severity == Severity.HIGH
        ]
        if p0_alone:
            priority = Priority.P0
            why = (
                "high-confidence credential-access / payload / persistence / "
                "explicit-confusion / swapped-package signal; act before install"
            )
        elif max(high_confidences) >= Confidence.MEDIUM or corroborating >= 2:
            priority = Priority.P1
            why = "high-severity signal with supporting confidence or corroboration"
        else:
            priority = Priority.P2
            why = (
                "severity is high but the evidence is a single low-confidence "
                "heuristic; verify, don't block"
            )
    elif effective_sev == Severity.MEDIUM:
        if corroborating >= 2:
            priority = Priority.P1
            why = (
                f"{corroborating} independent rules corroborate on this package; "
                "corroboration outranks any isolated single signal"
            )
        else:
            priority = Priority.P2
            why = "single medium-severity signal; plan a fix"
    else:
        priority = Priority.P3
        why = "informational / structural signal; investigate if paired"

    return RiskAssessment(
        package=package,
        priority=priority,
        max_severity=effective_sev,
        max_confidence=max_conf,
        corroborating_rules=corroborating,
        escalations=tuple(e.name for e in escalations),
        justification=why,
    )


def assess_all(findings: list[Finding]) -> list[RiskAssessment]:
    by_package: dict[tuple, list[Finding]] = defaultdict(list)
    packages: dict[tuple, PackageRef] = {}
    for f in findings:
        key = f.package.sort_key()
        by_package[key].append(f)
        packages[key] = f.package
    return [assess(packages[k], by_package[k]) for k in sorted(by_package)]


# ---------------------------------------------------------------------------
# Project score
# ---------------------------------------------------------------------------

SCORE_FORMULA = (
    "score = max(0, 100 - 40*P0 - 15*P1 - min(30, 5*P2) - min(10, 1*P3)); "
    "a clean project scores 100, any P0 drops it to 60 or below"
)

_SCORE_WEIGHTS = {Priority.P0: 40, Priority.P1: 15, Priority.P2: 5, Priority.P3: 1}
_SCORE_CAPS = {Priority.P2: 30, Priority.P3: 10}


def project_score(assessments: list[RiskAssessment]) -> int:
    """Transparent 0-100 supply-chain risk score (100 = clean)."""
    counts = Counter(a.priority for a in assessments)
    # "Verify this" findings are capped: a pile of them never reads as an attack.
    penalty = sum(
        min(_SCORE_CAPS.get(priority, 100), weight * counts[priority])
        for priority, weight in _SCORE_WEIGHTS.items()
    )
    return max(0, 100 - penalty)


def apply_risk_model(report: Report) -> None:
    """Populate report.assessments, project_score and score_formula in place."""
    report.assessments = assess_all(report.findings)
    report.project_score = project_score(report.assessments)
    report.score_formula = SCORE_FORMULA
