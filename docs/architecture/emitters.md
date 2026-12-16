# Emitters

The five emitters sit at the far bottom of the hourglass. Each is a **pure
function** `emit(report) -> str` over a finished, already-sorted `Report`. Because
`Report.finalize()` applies every stable sort once, **determinism is inherited by
construction** — no emitter has to sort anything, and the same scan produces
byte-identical output apart from the single `generated_at` timestamp.

## JSON — the canonical form

`json_emitter.emit(report)` is the machine-readable ground truth. Every finding
carries:

- `rule_id`, `severity`, `confidence`, `message`, `remediation`
- `package` (name, normalized, ecosystem, version, `alias`, `declared_in`)
- `evidence` (`file_path`, `line`, inert `snippet`)
- a stable **`fingerprint`** (see below)

Plus `schema_version` (2), the per-package `assessments`, the `project_score`, the
`score_formula` string, `coverage` (a `status` of `complete`, `partial` or `none`, and
the list of `gaps`), counts in `summary`, `ecosystems_scanned` and any `warnings`.
`project_score` is `null` when coverage is `none`. A `stowaway diff` report adds
`changes`.

## Text and Markdown

`text_emitter.emit(report, color, verbose)` is the terminal default: worst package
first, with the evidence and one fix each. `markdown_emitter.emit(report)` is sized
for a pull request comment.

Names and snippets come from untrusted files. The text emitter replaces control
characters, so a package name cannot move the cursor or recolor the screen. The
Markdown emitter also escapes markup, links and @mentions.

## HTML — the human report

`html_emitter.emit(report)` is a **single self-contained file**: inline CSS,
**no external requests** of any kind (no CDN, no web fonts, no analytics), every
value HTML-escaped. A security lead can open it offline and read:

- an executive band (score, priority counts),
- a findings table with **confidence visibly marked**,
- a per-ecosystem breakdown,
- full findings with evidence and concrete remediation,
- a methodology + limitations footer.

The "no external requests" property is a security guarantee, not a nicety: a
report you hand to someone must not phone home.

## SARIF 2.1.0 — the CI-native form

`sarif_emitter.emit(report)` produces SARIF 2.1.0 for GitHub code scanning: one
`rule` per detection rule, `results` with `level`, physical locations, and
**`partialFingerprints`** for dedup across runs. Upload it with
`github/codeql-action/upload-sarif`.

## Fingerprints tie it together

Every finding has two digests:

```
identity    = digest(rule_id · ecosystem · normalized_name · file_path)
fingerprint = digest(identity · content that was reviewed)
```

Both **exclude the line number and the message**, so moving a line or rewording a
message changes neither. They differ in what a content change does:

- **Baseline suppression (VEX-lite)** — `core/baseline.py` matches accepted
  findings by `fingerprint`. If the reviewed script or lockfile entry changes, the
  finding returns. A missing, malformed or version 1 baseline suppresses nothing and
  says so.
- **SARIF `partialFingerprints`** — uses `identity`, so GitHub keeps one alert open
  for a finding while its content changes.

---

Back to the **[architecture overview](overview.md)**, or on to the
**[threat model](../threat-model/typosquatting.md)**.
