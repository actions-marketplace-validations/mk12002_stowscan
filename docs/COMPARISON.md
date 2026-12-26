# How Stowscan compares

Several good tools cover parts of this problem. Their descriptions below come from
their public documentation as of December 2026 and may have changed. No tool here
was benchmarked against another.

| You want to | Use |
|---|---|
| Find known vulnerabilities (CVEs) | [OSV-Scanner](https://github.com/google/osv-scanner), `npm audit`, `pip-audit`, Dependabot |
| Analyze the source of one package deeply, with registry metadata | [GuardDog](https://github.com/DataDog/guarddog) |
| See what a new release of a package can do that the old one could not | Stowscan (`compare`), [malcontent](https://github.com/chainguard-dev/malcontent) (`diff`), [Socket](https://socket.dev) |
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

GuardDog judges one version at a time. We found no command that compares two (December 2026).

## Comparing two releases

`stowscan compare` is not the first to do this.

- **[malcontent](https://github.com/chainguard-dev/malcontent)** by Chainguard compares two files, archives or container images with
  thousands of YARA rules and ranks what is new. **Prefer it** for compiled programs and container images, and for depth.
- **[Socket](https://socket.dev)** is a hosted service. It reports new abilities of an update in pull requests, and knows a lot about
  each package. **Prefer it** if a service may see your dependencies and you want its research team behind the result.
- **[bumpdiff](https://socket.dev/npm/package/bumpdiff)** is a small npm tool for new abilities and hosts in npm updates.

**Prefer Stowscan** when you want the exact address or recipient that is new, one tool for npm, PyPI and crates, the whole pull
request in one command, or an offline comparison of two files.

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

- Look at registry metadata, or download packages, except where you ask for it (`compare` with a named release,
  `diff --contents`).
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
