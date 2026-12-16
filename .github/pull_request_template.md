<!--
Thanks for contributing to Stowscan. Please read docs/CONTRIBUTING.md first —
especially the inert-fixture law (the repo must never contain functional
malware) and the "calibration is the product" principle.
-->

## What & why

<!-- What does this change, and what problem does it solve? Link any issue. -->

Closes #

## Type of change

- [ ] Bug fix
- [ ] New detection rule / ecosystem
- [ ] Calibration change (adjusts a rule's severity/confidence/false-positive note)
- [ ] Docs / examples / tooling
- [ ] Other:

## Checklist

- [ ] `ruff check .` passes
- [ ] `mypy` passes
- [ ] `pytest` passes (all fixtures inert)
- [ ] New detection behavior has an **inert** fixture and a test asserting exact
      rule firings, confidences, and severities
- [ ] New/changed rules document their **false-positive modes** (shown by
      `stowscan rules list`)
- [ ] No new runtime dependency (or it is justified in the PR description)
- [ ] No fabricated threat intelligence (no invented CVEs, incidents, or stats)
- [ ] `CHANGELOG.md` updated under `[Unreleased]` if user-facing

## Notes for reviewers

<!-- Anything that needs special attention, or design decisions worth flagging. -->
