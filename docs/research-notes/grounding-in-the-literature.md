# Research notes: grounding in the literature

These are **design-provenance** notes — which concrete decision in Stowaway came
from which research insight. For the full competitive positioning and the source
list, see **[how it compares](../COMPARISON.md)**; this page is the shorter "why
we built it this way" companion.

## The popularity gap → R1 fires only on non-corpus names

The typosquatting literature (SpellBound / TypoGard,
[arXiv:2003.03471](https://arxiv.org/abs/2003.03471)) converges on a key idea:
a candidate is only suspicious when it is **far less popular** than the name it
resembles — two genuinely popular packages that happen to look alike are not an
attack. Stowaway's **offline analogue** of that popularity gap is a hard rule:
R1 fires only when the suspect is **not itself corpus-known**. That single
constraint removes a large class of false positives without any network call.

## The false-positive ceiling → confidence-first calibration

Naive typosquatting detection reports false-positive rates high enough to make a
tool unusable (TypoSmart, [arXiv:2502.20528](https://arxiv.org/html/2502.20528v1),
discusses rates as high as ~75% for naive approaches). The lesson Stowaway
internalizes: **a scanner that cries wolf gets uninstalled, after which it
catches nothing.** So confidence is first-class, low-confidence findings say
"verify" rather than "block," and every rule ships a mandatory false-positive
note. This is the origin of the *calibration is the product* thesis — see
[methodology](../methodology/detection-and-calibration.md).

## The Damerau–Levenshtein ≤ 2 finding → length-scaled thresholds

The empirical observation that a Damerau–Levenshtein distance of ≤ 2 covers the
large majority of historical typosquats directly informs R1's distance model.
Stowaway adds **length scaling** on top (a 1-edit gap means more on a short name
than a long one) and the **structural transforms** the pure-edit-distance model
misses — affix augmentation, token reordering, pluralization, delimiter changes.

## Encoded-payload detection → magic-byte inspection without a heavy dependency

Behavioral scanners (GuardDog, OSSGadget) detect encoded payloads and often use
Semgrep taint analysis for precision — at the cost of a substantial dependency
tree. Stowaway takes the same *idea* (a base64/hex literal that unpacks to an
executable header is a strong payload-drop signal) but implements it as an
in-memory **magic-byte** check with **zero runtime dependencies**, and leans on
[combination escalation](../architecture/risk-model.md) rather than dataflow
precision to keep the false-positive rate down. An explicit trade-off, stated as
one.

## What we deliberately did *not* borrow

- **Registry-metadata signals** (package age, maintainer changes, download
  counts) — these require network access and are out of scope by design. That
  layer belongs to networked tools; Stowaway complements them.
- **Dynamic / sandbox execution** — Stowaway is static-only; scanned code is
  never executed.

For the complete source list (SpellBound, TypoSmart, GuardDog/OpenSSF, and the
supply-chain-security reading list), see
[how it compares](../COMPARISON.md#research-behind-it).
