# Typosquatting (R1)

## The attack

An attacker publishes a package whose name is **one small mistake away** from a
popular one — `expresz` for `express`, `python3-dateutil` for `dateutil`,
`nmap-python` for `python-nmap` — and waits. Sooner or later a developer mistypes
a name, fat-fingers an adjacent key, copies a name with a Unicode look-alike, or
reaches for the "obvious" variant of a real package. The install succeeds, and
the attacker's code is now in the build.

It works because **package names are a namespace with no spell-check**. Registries
are first-come-first-served and don't reject a new name for being confusingly
close to an existing one.

## What Stowscan looks for

R1 compares the normalized name of each dependency, **declared or pulled in by
another package**, against a bundled
per-ecosystem **popularity corpus** and flags names that are suspiciously close to
a well-known one *without themselves being well-known*. The distance model
combines:

- **Damerau–Levenshtein distance 1–2**, length-scaled (a 1-edit difference means
  more on a short name than a long one).
- **Keyboard adjacency** — substitutions between physically adjacent keys.
- **Homoglyph / confusable folding** — `0` for `o`, `rn` for `m`, and Cyrillic, Greek or
  accented letters that look like Latin ones. A name that turns into a well-known one this
  way is reported however many letters were replaced.
- **Transpositions** — swapped adjacent characters.
- **Structural transforms** — the shapes that pure edit distance misses:
  prefix/suffix augmentation (`dateutil` → `python3-dateutil`), token reordering
  (`python-nmap` → `nmap-python`), pluralization, delimiter changes, and npm
  scope-strip.

These structural transforms are the part grounded in the typosquatting-detection
literature (TypoGard / SpellBound / TypoSmart); see
[research notes](../research-notes/grounding-in-the-literature.md).

**R1-ALIAS** covers a related trick: an npm alias, Cargo rename or Go `replace` that
installs one package under the name of another, well-known one.

## Calibration

A name close to a famous package is *suspicious*, not *proven malicious* — many
legitimate packages sit near popular names on purpose (ecosystem plugins,
community forks). So R1:

- fires only when the candidate is **not itself** among the 28,000 popular names,
- stays quiet for npm scopes and Go modules, whose owner controls the namespace, unless
  the owner's name is itself an imitation,
- carries a **confidence** that reflects how strong the signal is,
- reads "verify the dependency name," not "this is malware."

The escalation to near-certainty happens through **corroboration**: a typosquat
that *also* shows install-time behavior (R1 + R3) is escalated by the
[risk model](../architecture/risk-model.md), because two independent rules
agreeing on one package is a much stronger statement than either alone.

## Why offline matters here

R1 needs no network: the comparison is against a **bundled** corpus, so it runs
identically in an air-gapped CI runner. The trade-off is corpus freshness — a
stale corpus degrades recall — which is why the corpus is versioned and
overridable with `--corpus`. See [benchmarks/calibration](../CALIBRATION.md).
