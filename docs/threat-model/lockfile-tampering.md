# Lockfile tampering & structural signals (R4 / R5)

A lockfile is supposed to be the **trustworthy pin**: exact versions, exact
sources, exact integrity hashes. That makes it a high-value target — tamper with
the lock and you can redirect a dependency to malicious code while the manifest
still looks innocent.

## Lockfile integrity (R4)

| Id | Signal | Why it matters |
|---|---|---|
| **R4-MISMATCH** | Swapped package | The entry for one package downloads another name, another version, or code from git. The strongest sign of a tampered lockfile, and P0. |
| **R4-DRIFT** | Manifest ↔ lockfile drift | A declared dependency is missing from the lockfile beside it, or locked at a different major version. |
| **R4-HASH** | Integrity hash issues | Missing or downgraded integrity hashes (e.g. `sha1` where `sha512` is expected) weaken the guarantee that the fetched bytes match. |
| **R4-REGISTRY** | Registry-URL anomalies | A resolved source that is plain `http`, an IP literal, or a non-standard host — a redirect away from the expected registry. A host that most packages use is reported once, as a probable mirror. |
| **R4-SOURCE** | Git or URL source | No published, immutable version exists. Pinning a full commit hash lowers the risk. |

Which formats each check covers:

| Check | Lockfiles |
|---|---|
| R4-MISMATCH | npm, Yarn, pnpm and Bun by address; uv, Poetry, PDM and `pylock.toml` by file name and version |
| R4-HASH | npm, `Cargo.lock`, and uv, Poetry, PDM and `pylock.toml` |
| R4-REGISTRY, R4-SOURCE | every format that records an address. uv, PDM and `pylock.toml` name a registry and the address of each file; both are checked |
| R4-DRIFT | every format, beside its manifest |

`Cargo.lock`, `go.sum` and `Pipfile.lock` store no file address, so a swap shows there only as a
changed hash, which `stowscan diff` reports.

These are **structural** checks: they compare what the lockfile *claims* against
what a well-formed, consistent lockfile *should* claim. No network is required —
Stowscan isn't re-downloading packages to verify hashes; it's checking the
lockfile's internal consistency and the plausibility of its sources.

## Tampering shows best in a comparison

Some changes look normal in a single lockfile. [`stowscan diff`](../guide/diff-and-check.md)
compares two versions and reports a package whose contents changed under the same
version, one that gained an install script, and one that moved to another host.

## Structural signals (R5)

| Id | Signal | Why it matters |
|---|---|---|
| **R5-VERSION** | Version anomaly | An implausible version jump — the "99.99.99" shape used to win dependency-confusion resolution by always being "newest." |
| **R5-DEPTH** | Deep transitive chain | Unusually deep nesting can indicate an attempt to bury a malicious package where nobody reviews. |

R5 signals are **low-severity by default** (P3, informational) — they are context,
not accusations. They earn weight through [corroboration](../architecture/risk-model.md):
a version anomaly on a package that *also* trips R2 or R3 is far more interesting
than either alone.

## Known limitations (stated, not hidden)

- **Install scripts are not marked in every format.** npm and older pnpm lockfiles say
  which packages have one. Yarn, Bun and pnpm 9 do not, so `diff` cannot report a new
  one there.
- **The binary `bun.lockb` cannot be read.** It is listed as not covered; `bun.lock` is
  supported.
- **Hash *verification* is out of scope.** R4-HASH checks that hashes are present
  and strong, not that they match freshly downloaded bytes — that would require
  network access. See [how it compares](../COMPARISON.md).

These are documented rather than papered over, in keeping with Stowscan's
principle that *a clean scan is evidence, not proof.*
