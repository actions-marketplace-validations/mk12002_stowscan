# How Stowscan compares

Several good tools cover parts of this problem. Their descriptions below come from
their public documentation as of December 2026 and may have changed. No tool here
was benchmarked against another.

| You want to | Use |
|---|---|
| Find known vulnerabilities (CVEs) | [OSV-Scanner](https://github.com/google/osv-scanner), `npm audit`, `pip-audit`, Dependabot |
| Analyze the source of one package deeply, with registry metadata | [GuardDog](https://github.com/DataDog/guarddog) |
| Audit GitHub Actions thoroughly | [zizmor](https://github.com/zizmorcore/zizmor) |
| Block malicious packages at the moment of `npm install` | [Safe Chain](https://github.com/AikidoSec/safe-chain), [npq](https://github.com/lirantal/npq) |
| Check a whole repository offline, including its lockfile, install scripts and auto-run files | Stowscan |

They work well together. Stowscan replaces none of them.

## GuardDog

The closest neighbor. It analyzes the source of npm, PyPI, Go, RubyGems and Rust
packages, GitHub Actions and VS Code extensions, using Semgrep and YARA rules plus
registry metadata. It outputs SARIF and can scan local files.

**Prefer GuardDog** to inspect a package's full source, for metadata signals such as
package age and maintainer changes, or for RubyGems and extensions.

**Prefer Stowscan** to check a repository rather than a package: whether the lockfile
installs what it claims, what a pull request changes, which files run on opening,
and which protections are switched off. Stowscan also needs no network, no
dependencies and no Docker on Windows.

## OSV-Scanner

Matches your dependencies against the OSV database, which also lists malicious
packages, and has an offline mode. It is the right tool for vulnerabilities and
covers far more ecosystems. It reports only what is already known. Stowscan also
looks for what nobody has reported yet.

## zizmor

A dedicated static analyzer for GitHub Actions. Stowscan's four R8 rules cover only
the mistakes behind well-known package compromises. If workflows are your concern,
use zizmor.

## Package manager protections

npm, pnpm and Yarn now have strong protections of their own, such as approving
install scripts and waiting before installing new releases. Turn them on first.
Stowscan's R9 rules report a repository that turns them off.

## What Stowscan does differently

- **It treats the repository as the suspect.** Recent npm worms persist in agent
  hooks and editor tasks, which dependency scanners do not read.
- **A silent gap is a bug.** What could not be read is listed. Nothing readable means
  no score, not a perfect one.
- **Nothing in the project can switch it off.** Its `.gitignore` and `stowscan.toml`
  are ignored unless you opt in, and an accepted finding returns if the content
  changes.
- **Same input, same output**, apart from one timestamp.

## What it does not do

- Look at registry metadata, or download packages. It can scan a package file that you
  downloaded.
- Run code in a sandbox.
- Follow data through a program. Semgrep-based tools are more precise here.
- Claim to beat the tools above. Its [measured results](EVIDENCE.md#real-malware) cover
  Stowscan alone.

## Research behind it

- [SpellBound: Defending Against Package Typosquatting (arXiv:2003.03471)](https://arxiv.org/abs/2003.03471)
- [TypoSmart: Low False-Positive Typosquatting Detection (arXiv:2502.20528)](https://arxiv.org/html/2502.20528v1)
- [GuardDog, OpenSSF write-up](https://openssf.org/blog/2025/03/28/guarddog-strengthening-open-source-security-against-supply-chain-attacks/)
- [Understanding NPM Malicious Package Detection (arXiv:2603.27549)](https://arxiv.org/html/2603.27549v1)

The [research notes](research-notes/grounding-in-the-literature.md) say which design
decision came from which paper.
