"""`stowscan compare`: what a release can do that the one before could not.

A hijacked package keeps its name, its README and nearly all of its code. What
changes is small: one more address, a script at install, a dependency nobody
knows. This reads both releases in full and reports only that difference.

Both are untrusted. They are unpacked by `archive`, read as text, and never run.
"""

from __future__ import annotations

import tempfile
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from pathlib import Path

from stowscan import archive
from stowscan.abilities import HIGH, LOW, MEDIUM, Ability, Profile, profile
from stowscan.check import MALICIOUS, SUSPICIOUS, UNKNOWN, check_package
from stowscan.core.corpus import Corpus
from stowscan.core.engine import is_ignored, scan
from stowscan.core.intel import Intel, load_intel
from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    PackageChange,
    PackageRef,
    Report,
    Severity,
    content_digest,
)
from stowscan.core.risk import apply_risk_model


def _entry(rule: str, name: str, description: str, fp_note: str) -> dict[str, str]:
    return {"id": rule, "name": name, "description": description, "fp_note": fp_note}


_COMMON = "Reported by `stowscan compare` and `stowscan diff --contents` only."

CATALOG = [
    _entry("U-INSTALL", "Update runs code at install", "The new release runs a script, setup file or startup file by itself, and the old one did not, or runs a different command.", f"Native packages gain build steps. {_COMMON}"),
    _entry("U-HIDDEN", "Update hides code", "Code that decodes and runs text, was put through an obfuscator, or hides an address in base64, where the old release had none.", "Some vendors obfuscate commercial code."),
    _entry("U-SECRET", "Update reads secrets", "The new release names places where credentials are stored, or reads every environment variable.", "Tools for clouds and registries read these files for good reasons."),
    _entry("U-TOKEN", "Update reads a secret variable", "An environment variable with a name like NPM_TOKEN that the old release did not read.", "Normal when a service is added."),
    _entry("U-DROP", "Update contacts a drop point", "A callback, paste or chat webhook service that the old release did not contact.", "Integrations with Discord or Telegram use the same addresses."),
    _entry("U-SHELL", "Update can take over the machine", "A remote shell, a download piped into a shell, a file that is downloaded and then started, or a Windows tool that attackers use to start programs.", "Installers of command-line tools print or run `curl ... | sh`."),
    _entry("U-STAY", "Update can make itself permanent", "Names shell profiles, cron, systemd or startup folders for the first time.", "Command-line tools do this to install shell completion."),
    _entry("U-PUBLISH", "Update can publish packages", "Runs `npm publish` or `twine upload`, or asks the registry whose token it holds. Worms spread this way.", "Release tools do this."),
    _entry("U-MAIL", "Update names a new e-mail address", "An e-mail address in the code that the old release did not have. HIGH when it is used as a recipient.", "Contact addresses in help texts are LOW."),
    _entry("U-HOST", "Update contacts a new address", "Hosts in the code that no file of the old release named. HIGH for a bare IP address, MEDIUM where the file opens connections, else LOW.", "Every new feature that uses a service does this. Ask whether the address fits the feature."),
    _entry("U-NET", "Update opens connections", "The package used no network functions before.", "A new feature may need them."),
    _entry("U-RUN", "Update starts programs", "The package started no other programs before.", "A new feature may need it."),
    _entry("U-CODE", "Update runs text as code", "`eval`, `new Function` or `exec`, where the old release had none.", "Template engines and bundlers generate such code."),
    _entry("U-WALLET", "Update touches crypto wallets", "Code that talks to a browser wallet, for the first time.", "Expected only in packages for blockchains."),
    _entry("U-MACHINE", "Update identifies the machine", "Reads the host name, user name or network interfaces for the first time.", "Telemetry and locks do this."),
    _entry("U-BINARY", "Update contains a program", "A compiled program or library, where the old release had none.", "Native packages ship these. Compiled code is not analyzed."),
    _entry("U-DEP", "Update brings a new dependency", "A dependency that the old release did not have. MEDIUM when the package is not widely used, HIGH when it looks like a trap, does not come from the registry, or is less than 30 days old (known only when Stowscan downloads the releases).", "Libraries get split up. Read the new package too: `stowscan compare` does not follow it."),
    _entry("U-ORIGIN", "Update was published in another way", "The old release was published by a CI job with provenance, the new one was not; or another account published it.", "Known only for releases that Stowscan downloads. Teams change their release process."),
]  # fmt: skip

_TEXT = {
    "U-INSTALL": "now runs code at install",
    "U-HIDDEN": "now hides code",
    "U-SECRET": "now reads",
    "U-TOKEN": "now reads the secret variable",
    "U-DROP": "now contacts a service that attackers use to collect data",
    "U-SHELL": "can now take over the machine",
    "U-STAY": "now names places that start programs by themselves",
    "U-PUBLISH": "can now publish packages with the tokens it finds",
    "U-NET": "now opens network connections, which it did not before",
    "U-RUN": "now starts other programs, which it did not before",
    "U-CODE": "now runs text as code, which it did not before",
    "U-WALLET": "now talks to crypto wallets in the browser",
    "U-MACHINE": "now reads the name of the machine or its user",
    "U-BINARY": "now contains a compiled program",
}
_FIX = "Read the code at this place before you update. If the release notes do not explain it, stay on the old release."


@dataclass(frozen=True)
class Origin:
    """What a registry says about how a release was published."""

    publisher: str = ""
    attested: bool = False


# (ecosystem, package) -> the day its first release appeared, None if nobody can say.
FirstPublished = Callable[[str, str], date | None]
_YOUNG, _SETTLED = 30, 180  # days


def _by_age(first: date | None, today: date) -> tuple[Severity | None, str]:
    """What the age of an unknown package changes: (severity or None, what to say)."""
    if first is None:
        return None, "not among the widely used packages, and its age is unknown."
    days = max(0, (today - first).days)
    if days < _YOUNG:
        # Attackers publish the package first and pull it in hours or days later.
        return HIGH, f"which nobody uses yet: it was first published {days} day{'' if days == 1 else 's'} ago."
    if days >= _SETTLED:
        return MEDIUM, f"not among the widely used packages, but published since {first.isoformat()}."
    return None, f"not among the widely used packages, first published on {first.isoformat()}."


def _text(rule: str, severity: Severity, items: list[str]) -> str:
    names = ", ".join(items[:5]) + (f" and {len(items) - 5} more" if len(items) > 5 else "")
    if rule == "U-MAIL":
        verb = "now sends e-mail to" if severity == HIGH else "names an e-mail address it did not before:"
        return f"{verb} {names}"
    if rule == "U-HOST":
        verb = "can now contact" if severity >= MEDIUM else "names an address it did not before:"
        return f"{verb} {names}"
    joined = _TEXT[rule]
    if not names:
        return joined
    return f"{joined} {names}" if rule in ("U-SECRET", "U-TOKEN") else f"{joined}: {names}"


def _new_abilities(old: Profile, new: Profile) -> list[Finding]:
    groups: dict[tuple[str, Severity], list[Ability]] = defaultdict(list)
    for key, ability in sorted(new.abilities.items()):
        before = old.abilities.get(key)
        if before is not None and before.severity >= ability.severity:
            continue
        if ability.rule == "U-HOST":
            if ability.what.partition("\x1f")[2] in old.domains:
                continue
            ability = replace(ability, what=ability.what.partition("\x1f")[0])
        groups[(ability.rule, ability.severity)].append(ability)
    findings = []
    for (rule, severity), abilities in sorted(groups.items()):
        items = list(dict.fromkeys(a.what for a in abilities if a.what))
        first = abilities[0]
        findings.append(
            Finding(
                rule_id=rule,
                package=new.package,
                evidence=Evidence(first.file, first.line, first.snippet),
                confidence=max(a.confidence for a in abilities),
                severity=severity,
                message=_text(rule, severity, items),
                remediation=_FIX,
                content_hash=content_digest("\n".join(items)),
            )
        )
    return findings


def _outside(spec: str) -> bool:
    return "://" in spec or spec.startswith(("git+", "github:", "file:")) or "@ " in spec


def _new_dependencies(
    old: Profile,
    new: Profile,
    corpus: Corpus,
    intel: Intel,
    first_published: FirstPublished | None = None,
    today: date | None = None,
) -> list[Finding]:
    findings = []
    today = today or datetime.now(UTC).date()
    ecosystem = new.package.ecosystem
    for name in sorted(new.dependencies.keys() - old.dependencies.keys()):
        spec = new.dependencies[name]
        verdict = check_package(name, ecosystem, corpus, intel)
        severity, confidence = {
            MALICIOUS: (Severity.CRITICAL, Confidence.HIGH),
            SUSPICIOUS: (HIGH, Confidence.MEDIUM),
            UNKNOWN: (MEDIUM, Confidence.MEDIUM),
        }.get(verdict.status, (LOW, Confidence.HIGH))
        detail = "not among the widely used packages." if verdict.status == UNKNOWN else verdict.detail
        if verdict.status == UNKNOWN and corpus.is_known(new.package.name, ecosystem):
            # A widely used package rarely starts to depend on one that nobody else uses.
            severity = HIGH
        same_owner = name.startswith("@") and name.partition("/")[0] == new.package.name.partition("/")[0]
        if same_owner:
            severity, detail = LOW, "from the same owner."
        elif _outside(spec):
            severity, detail = max(severity, HIGH), f"it does not come from the registry but from {spec[:100]}"
        elif verdict.status == UNKNOWN and first_published is not None:
            by_age, detail = _by_age(first_published(ecosystem, name), today)
            severity = by_age or severity
        findings.append(
            Finding(
                rule_id="U-DEP",
                package=new.package,
                evidence=Evidence("package.json" if ecosystem == "npm" else "metadata", 0, f"{name} {spec}"[:200]),
                confidence=confidence,
                severity=severity,
                message=f"now needs '{name}', {detail}",
                remediation=f"Look at '{name}' before you update; its code arrives with this release.",
                content_hash=content_digest(f"{name} {spec}"),
            )
        )
    return findings


def _new_origin(package: PackageRef, old: Origin | None, new: Origin | None) -> list[Finding]:
    if old is None or new is None:
        return []
    if old.attested and not new.attested:
        severity, text = MEDIUM, "was published without provenance; the old release had a signed record of the CI job"
    elif not new.attested and old.publisher and new.publisher and old.publisher != new.publisher:
        severity, text = LOW, f"was published by '{new.publisher}'; the old release by '{old.publisher}'"
    else:
        return []
    return [
        Finding(
            "U-ORIGIN", package, Evidence("registry", 0, new.publisher), Confidence.HIGH, severity, text,
            "Look for this release in the project's repository. A stolen account publishes without one.",
            content_digest(text),
        )
    ]  # fmt: skip


def _known(finding: Finding) -> tuple[str, str]:
    return finding.rule_id, finding.message.partition(" (origin:")[0]


def _counts(old: Profile, new: Profile) -> str:
    before, after = old.files, new.files
    changed = sum(1 for f in before.keys() & after.keys() if before[f] != after[f])
    return (
        f"{len(after.keys() - before.keys())} files added, {changed} changed, "
        f"{len(before.keys() - after.keys())} removed"
    )


def compare_packages(
    old: Path,
    new: Path,
    corpus: Corpus,
    *,
    origins: tuple[Origin, Origin] | None = None,
    intel: Intel | None = None,
    first_published: FirstPublished | None = None,
    ignore_rules: tuple[str, ...] = (),
    generated_at: str | None = None,
) -> Report:
    """Report on the package `new`, holding only what `old` did not already have.

    Each is a package file, or a folder with an unpacked package. `first_published` may ask a
    registry how old a new dependency is; without it nothing goes online."""
    intel = load_intel() if intel is None else intel

    def read(path: Path) -> tuple[Report, Profile]:
        with tempfile.TemporaryDirectory(prefix="stowscan-", ignore_cleanup_errors=True) as work:
            root, skipped = archive.lay_out(path, Path(work))
            found = scan(root, corpus, None, generated_at, intel=intel, ignore_rules=ignore_rules)
            archive.note_skipped(found, skipped)
            return found, profile(root)

    before, was = read(old)
    report, now = read(new)
    accepted = {_known(f) for f in before.findings}
    # A finding about the exact release (known malware) holds, whatever the old one was.
    report.findings = [f for f in report.findings if _known(f) not in accepted or f.rule_id == "R6"]
    added = [
        *_new_abilities(was, now),
        *_new_dependencies(was, now, corpus, intel, first_published),
        *_new_origin(now.package, *(origins or (None, None))),
    ]
    report.findings += [f for f in added if not is_ignored(f.rule_id, ignore_rules)]
    report.gaps = [*report.gaps, *now.gaps, *(f"in the old release: {gap}" for gap in was.gaps)]
    report.changes = [PackageChange(now.package.ecosystem, now.package.name, was.package.version, now.package.version)]
    report.warnings.append(_counts(was, now))
    if was.package.normalized != now.package.normalized:
        report.warnings.append(f"these are two different packages: {was.package.name} and {now.package.name}")
    apply_risk_model(report)
    report.finalize()
    report.target = f"{old} -> {new}"
    return report
