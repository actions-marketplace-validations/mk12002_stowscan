# Security Policy

Stowscan is a security tool that **parses untrusted input** — the manifests,
lockfiles, and install scripts of projects it scans may be authored by an
attacker. Its own security posture therefore matters as much as its detections.
This document covers both: how to report a vulnerability, and the guarantees
Stowscan makes about its own behavior.

## Supported versions

Stowscan is pre-1.0. Security fixes land on `main` and in the next release.

| Version | Supported |
|---|---|
| `0.2.x` | ✅ |
| `< 0.2` | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for a security vulnerability.**

Report privately via GitHub's **[Private vulnerability reporting](https://github.com/mk12002/stowscan/security/advisories/new)**
(Security tab → *Report a vulnerability*). Include:

- affected version / commit,
- a minimal reproduction (an inert manifest or lockfile is ideal — see the
  inert-fixture law in [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)),
- the impact you observed (crash, path escape, resource exhaustion, false
  silence, etc.).

Expect an acknowledgement within a few days. Coordinated disclosure is
appreciated; we will credit reporters who wish to be named.

## What counts as a vulnerability in Stowscan

Because Stowscan processes hostile input offline, the security-relevant failure
modes are specific:

- **Arbitrary file read / path escape** — a scanned manifest causing Stowscan to
  read a file *outside* the scan root (via `../` traversal or a symlink). Every
  read must go through `read_text_capped`, which confines to the root; a bypass
  is a vulnerability. See [tests/test_security.py](tests/test_security.py).
- **Code execution** — Stowscan is static-only; scanned code is **never
  executed**. Any path that executes, `eval`s, or imports scanned content is a
  critical vulnerability. So is a setting in the project, such as its git configuration,
  that makes Stowscan start a program.
- **Network access during a scan** — only `stowscan update` and `--ai` may
  use the network. Anything else that does is a vulnerability.
- **AI review** — an answer that changes a priority or an exit code, a key or a known kind
  of secret that leaves the machine where it should not, or a setting in the scanned
  project that turns the review on.
- **A project that silences its own scan** — for example through its
  `.gitignore`, a `stowscan.toml` or a crafted name that rewrites the terminal.
- **MCP output that carries instructions** — file contents from a scanned project
  reaching a model through `stowscan mcp`.
- **Denial of service** — a crafted input causing unbounded CPU, memory, or
  recursion (ReDoS, decompression/decode amplification, deep-nesting
  `RecursionError`). Parsers cap file sizes, bound `.gitignore` cost, and catch
  `RecursionError`. A crash or hang on adversarial input is a vulnerability.
- **Detection integrity** — a trivially reachable way to make a genuinely
  malicious pattern silently disappear (false negative by construction) is a
  security concern, not merely a calibration bug.

Ordinary heuristic false positives / false negatives are **not** security
vulnerabilities — they are calibration, tracked as regular issues. Every rule
documents its false-positive modes on purpose.

## Stowscan's own security guarantees

- **Zero runtime dependencies.** A security tool's own dependency tree is an
  attack surface; Stowscan is standard-library only. This is enforced by
  `dependencies = []` in [pyproject.toml](pyproject.toml).
- **Offline, static, deterministic.** No network during a scan (a test checks that
  only `update.py` and `ai.py` import networking), no execution of scanned code, same input →
  byte-identical output, apart from one report timestamp.
- **Defensive parsing.** All reads are size-capped and root-confined; malformed
  input yields a LOW finding, never a crash.
- **Attacked on purpose.** The [evidence page](docs/EVIDENCE.md#attacks-on-stowscan-itself)
  lists what was tried, including the attacks that worked before they were fixed.
- **Verifiable releases.** GitHub Actions are pinned to exact commits, and each release
  carries a build attestation that `gh attestation verify` can check.
- **An inert repository.** Stowscan detects malware; the repo contains none.
  Every fixture is a benign mimic, enforced by
  [tests/test_inertness_guard.py](tests/test_inertness_guard.py).

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full parser-hardening
stance.
