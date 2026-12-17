# Vision

Stowscan answers one question: **is this repository safe to open, install and
build?**

Vulnerability scanners answer a different one, whether a dependency has a known flaw.
Attacks usually have no CVE when they happen, and some never get one.

## Who it is for

- Teams that want a pull request check for malicious or mistyped dependencies.
- Anyone about to clone and open a repository they do not know.
- Coding agents that install packages by themselves.
- Places without internet access.

## Principles

1. **Few false alarms first.** One false P0 on a popular package and people switch it
   off. Single signals stay low; combinations raise the alarm.
2. **Say what was not checked.** A gap is listed, never scored as clean.
3. **The scanned project is untrusted.** Nothing in it can run, hide itself, or change
   how it is judged.
4. **Scans are offline and never execute code.** Updating the malware data is a
   separate command you choose to run.
5. **Every finding points to evidence** and says how to fix it.
6. **The same input gives the same output.**
7. **No accusations by guesswork.** Only public datasets call a package malicious. A
   heuristic says "verify".
8. **No malware in this repository**, not even as an example.

## Not goals

A CVE scanner, a sandbox, a license checker, a web dashboard, or detection by a
language model.

## Next

1. The [malware benchmark](EVIDENCE.md) for other scanners, side by side.
2. Reading the install scripts of Python packages from an existing environment.
3. RubyGems, Maven and NuGet.
