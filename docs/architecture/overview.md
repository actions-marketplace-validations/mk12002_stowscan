# Architecture overview

Stowscan is a **layered, one-pass pipeline shaped like an hourglass**. This page
is the map: the layers, the strict dependency direction, the six-stage pass, and
the end-to-end journey of a single finding. The pages that follow zoom into each
box.

## The package layout

```
src/stowscan/
├── core/                 # depends on nothing internal, except the engine
│   ├── models.py         # shared data types
│   ├── risk.py           # findings -> priority and score
│   ├── corpus.py         # popular names and name matching
│   ├── intel.py          # known-malicious names, read from local files
│   ├── versions.py       # does a version fall in a declared range
│   ├── baseline.py       # accepted findings
│   ├── config.py         # stowscan.toml
│   └── engine.py         # discover -> collect -> scan
├── ecosystems/           # file formats -> ScanContext
│   ├── base.py           # the Ecosystem interface and the safe-read helpers
│   ├── npm_eco.py  npm_locks.py  pypi_eco.py  go_eco.py  cargo_eco.py
│   ├── repo_eco.py       # auto-run files, workflows, install policy
│   └── hooks.py          # follows a hook command to the files it runs
├── rules/                # ScanContext -> findings
│   ├── typosquat.py (R1)  confusion.py (R2)  behavior.py (R3)  lockfile.py (R4)
│   ├── structure.py (R5)  malware.py (R6)    repo.py (R7, R8, R9)
├── emitters/             # Report -> text, JSON, HTML, SARIF, Markdown
├── data/                 # popular names and malware names
├── archive.py            # unpack one package file safely and scan it
├── diff.py  check.py     # compare two states; judge one name
├── compare.py            # what one release can do that another could not (U rules)
├── abilities.py          # everything the code of one package can do
├── fetch.py              # downloads named releases through update.py
├── mcp_server.py         # the same two abilities for coding agents
├── ai.py                 # --ai: the optional review; uses the network
├── update.py             # downloads malware data; uses the network
└── cli.py
```

## The dependency rule

Dependencies point in **one direction only — toward a stable `core`**. Apart from
`core/engine.py`, nothing in `core` imports from `ecosystems`, `rules`, or `emitters`.

```mermaid
flowchart TD
  CLI[cli.py] --> ENG[core/engine.py]
  ENG --> ECO[ecosystems]
  ENG --> RUL[rules]
  ENG --> EMI[emitters]
  ECO --> CORE[core: models / risk / corpus / baseline]
  RUL --> CORE
  RUL --> COR[corpus]
  EMI --> CORE
  COR --> CORE
```

The payoff is testability: `tests/test_risk.py` imports only `core.models` and
`core.risk`, so the **entire calibration specification runs with no parsers and
no manifests in existence**. That is the layering paying for itself.

### The one deliberate exception: the engine

Orchestration inherently means "know about all the pieces," so `core/engine.py`
is the single component allowed to import upward into `ecosystems` and `rules`.
It does so **inside the `scan()` function**, not at module top level — which keeps
`import stowscan.core.models` free of heavy transitive imports and keeps the
truth-table tests fast and isolated. A controlled, localized exception, not a
hole in the principle.

## Comparing two releases

`stowscan compare` and `diff --contents` ask another question: what can the new release do that the old one could not?

```mermaid
flowchart LR
  OLD[Old release] --> A1[abilities.py]
  NEW[New release] --> A2[abilities.py]
  A1 --> C[compare.py: only what is new]
  A2 --> C
  C --> U[U findings] --> RISK[core/risk.py] --> OUT[report + exit code]
```

Releases given by name are downloaded by `fetch.py`, checked against the registry's hash, and never run.

## The one-pass pipeline

A single scan is one pass through six stages:

```mermaid
flowchart LR
  A[Project directory] --> B[1 · Walk &amp; discover]
  B --> C[2 · Per-ecosystem parse → ScanContext]
  C --> D[3 · Run the rules → Findings]
  D --> E[4 · Risk model → priorities + score]
  E --> F[5 · Finalize → stable sort]
  F --> G[6 · Emit → report + exit code]
```

| Stage | Where | What it does |
|---|---|---|
| 1 Walk & discover | `engine.discover` | Recurse the tree, set installed packages aside, never follow links, cap files walked; return only allow-listed names, and list what was not covered. |
| 2 Parse | `Ecosystem.scan` | Each ecosystem turns its raw formats into a uniform `ScanContext` of `PackageRef` / `LockedPackage` / `InstallScript` / `RepoFile` / `PackageIndex`. The **only** stage that touches file formats. |
| 3 Rules | `rules/*.run(ctx, corpus)` | Pure functions produce `Finding`s from the context. |
| 4 Risk model | `risk.apply_risk_model` | Group by package → per-package `RiskAssessment` (P0–P3), project score (0–100). Combination escalation and corroboration happen here. |
| 5 Finalize | `Report.finalize` | Stable sort of everything, so output is deterministic. |
| 6 Emit + gate | `emitters/*`, `cli` | Serialize to the requested format(s); `--fail-on` sets the exit code. |

## The hourglass — the key idea

```mermaid
flowchart TD
  subgraph TOP[Wide top: many file formats]
    NPM[npm parser]
    PYPI[PyPI parser]
    GO[Go parser]
    CARGO[Cargo parser]
    REPO[Repository files]
  end
  NPM --> WAIST
  PYPI --> WAIST
  GO --> WAIST
  CARGO --> WAIST
  REPO --> WAIST
  WAIST[["ScanContext — the narrow waist<br/>(PackageRef · LockedPackage · InstallScript · RepoFile)"]]
  WAIST --> R1[R1 typosquat]
  WAIST --> R2[R2 confusion]
  WAIST --> R3[R3 behavior]
  WAIST --> R4[R4 lockfile]
  WAIST --> R5[R5 structure]
  WAIST --> R6[R6 known malware]
  WAIST --> R7[R7–R9 repository]
  subgraph BOTTOM[Wide bottom: rules → risk → emitters]
    R1
    R2
    R3
    R4
    R5
    R6
    R7
  end
```

All ecosystem-specific mess is confined to the **top** (the parsers). All
detection logic lives at the **bottom** (the rules), operating only on the narrow
waist. A rule does not know or care whether a `PackageRef` came from
`package.json` or `Cargo.toml`.

This is why Stowscan supports **N ecosystems and M rules with roughly N + M code,
not N × M**. Add an ecosystem → R1 to R6 work on it at once, where
they apply. Add a rule → it works on every ecosystem at once. When you
extend Stowscan you are almost always adding to the top or the bottom — never
widening the waist.

### The cost of the hourglass

The waist is **lossy on purpose**. A rule sees a `PackageRef` and an
`InstallScript`, not the raw file — so a rule cannot use an ecosystem detail the
parser didn't surface. A rule needing, say, npm's `peerDependencies` requires
*first* extending the model (`core/models.py`) and the parser, then the rule.
Widening the waist is a bigger decision than adding a rule, because every parser
and rule sees it. That is why the data model is the system's true center of
gravity.

## One finding, end to end

Tracing the `expresz` typosquat from the sample project:

1. **Walk** — the engine finds `package.json`.
2. **Parse** — `npm_eco` emits `PackageRef(name="expresz", normalized="expresz", ecosystem="npm", declared_in="package.json")`.
3. **Rule** — `typosquat.run` finds `expresz` is one keyboard-adjacent edit from `express` (a top-tier package) and emits `Finding(rule_id="R1", severity=HIGH, confidence=HIGH, …)`.
4. **Risk** — `apply_risk_model` groups by package; one HIGH R1 with no behavior → `Priority.P1`.
5. **Finalize** — sorted by `(priority, ecosystem, normalized, rule_id, …)`.
6. **Emit** — each emitter serializes it deterministically; `--fail-on P1` exits 1.

Every finding in every scan takes exactly this journey.

---

Next: **[Engine & walker](engine-and-walker.md)** — how discovery stays bounded
and safe on untrusted trees.
