# Methodology: detection & calibration

Stowscan makes three hard commitments — **offline, static, deterministic** — and
one product thesis: **calibration is the product**. This page explains the
methodology those commitments produce.

## Offline, static, deterministic

- **Offline** — no network during a scan. Detection compares against a
  *bundled* corpus and inspects *local* files. The same scan runs identically in
  an air-gapped CI runner. The cost is corpus freshness (a stale corpus degrades
  typosquat recall), which is why the corpus is versioned and overridable, and why
  `stowscan update` exists as a separate, opt-in command for malware data.
- **Static** — scanned code is **never executed**. Install hooks are read as
  text and matched against behavioral patterns; encoded payloads are decoded in
  memory and inspected by magic bytes, never written or run. The cost is that
  determined obfuscation can evade static patterns — Stowscan raises the cost of
  the common shapes, it does not claim to see through everything.
- **Deterministic** — same input → **byte-identical** output, apart from a single
  `generated_at` timestamp. Every stable sort is applied once in
  `Report.finalize()`, so every emitter inherits determinism. This is what
  makes Stowscan safe as a CI gate: a scan can't flap.

## Why offline static heuristics, and where they stop

Two layers of supply-chain defense exist, and they're complementary:

| Layer | Examples | Needs network? |
|---|---|---|
| **Offline static** (Stowscan) | name similarity, install-hook shapes, lockfile consistency | No |
| **Registry-metadata / dynamic** | maintainer changes, publish timestamps, download counts, sandboxed execution | Yes |

Stowscan deliberately owns the first layer completely and stays out of the
second. It catches the attacks that have **no CVE** — the ones an SCA/CVE matcher
can't see because there's no advisory yet — and hands off the metadata layer to
tools built for it. See [how it compares](../COMPARISON.md).

## The false-positive / false-negative asymmetry

A scanner has two ways to be wrong, and they are **not** symmetric in cost:

- A **false positive** that blocks a merge burns developer trust. A few of those
  and the tool gets disabled — after which it catches *nothing*.
- A **false negative** is a miss, but Stowscan never claimed to be complete
  ("a clean scan is evidence, not proof").

So the calibration bias is explicit: **when in doubt, lower the confidence, not
raise the severity.** Every finding carries a confidence mark; low-confidence
findings read "verify," not "block." Every rule documents its false-positive
modes (printed by `stowscan rules list`) — the FP note is *mandatory* for a new
rule.

## Corroboration over volume

Rather than turning up the volume on any single heuristic, Stowscan rewards
**agreement between independent rules**:

- Two independent MEDIUM findings on one package outrank one low-confidence HIGH.
- A typosquatted name that *also* behaves at install time (R1 + R3) escalates.
- Two exfiltration behaviors in the same script (B7) escalate to CRITICAL.

This is the core of the [risk model](../architecture/risk-model.md), and it's why
the popularity gap and the combination escalation — not raw pattern counts — carry
the detection weight.

## The truth table as specification

The `(rule combination → expected priority)` mapping lives in
[`tests/test_risk.py`](https://github.com/mk12002/stowscan/blob/main/tests/test_risk.py)
and is the **specification** the risk code must satisfy. Calibration changes are
made by editing the table and making the code pass it — never by nudging
thresholds until a demo looks right. A reviewer reads the intended behavior
without reading the implementation.

## Dogfooding & inert fixtures

Detection is proven two ways:

- **True positives** — the fixture suite asserts *exact* rule firings,
  confidences, and severities on **inert benign mimics** of each attack class.
- **Zero functional malware in the repo** — the inert-fixture law is enforced by
  `tests/test_inertness_guard.py`. CI also dogfoods: Stowscan scans its own
  CRITICAL fixture and must trip the P0 gate, and scans a clean fixture and must
  pass it.

False alarms are measured separately, on popular package names, installed packages and
real projects. See [calibration](../CALIBRATION.md). Detection is measured
on real malicious packages, half of them kept aside while the rules were written. See
[evidence](../EVIDENCE.md).
