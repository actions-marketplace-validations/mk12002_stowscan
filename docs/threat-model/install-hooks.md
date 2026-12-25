# Install-hook behavior (R3 / B1–B9)

## The attack

The most dangerous supply-chain payloads run **at install time — before you ever
`import` the package**. A dependency's `postinstall` script (npm), `setup.py`
body (PyPI), or `build.rs` (Cargo) executes automatically when the package is
installed, often on a developer laptop or a CI runner with broad credentials.
That is the moment attackers target: harvest environment variables and tokens,
read credential files, phone home, drop a second-stage binary, or establish
persistence.

It works because **installation is code execution**, and most developers never
read the install hooks of their transitive dependencies.

## What Stowscan looks for

R3 statically inspects install-script text (never executing it) for behavior
classes, each a rule id:

| Id | Behavior | Example shape |
|---|---|---|
| **B1** | Network at install | outbound request in an install hook |
| **B2** | Environment harvesting | bulk read of `process.env` / `os.environ` |
| **B3** | Credential-path access | reads of `~/.aws`, `~/.npmrc`, SSH keys, … |
| **B4** | Obfuscation | encoded/packed source that hides intent |
| **B5** | Payload drop | writing/decoding an executable; includes **decoded-payload magic-byte** detection (a base64 blob that decodes to an ELF/PE/Mach-O header) |
| **B6** | Persistence gestures | cron/registry/profile modification |
| **B7** | **Combination escalation** | two of B1/B2/B3 in the *same* script |
| **B8** | Host reconnaissance | `whoami`, `os.hostname()` and similar |
| **B9** | Known drop point | webhook.site, Discord and Telegram hooks, tunnels, paste sites, security-testing callbacks |
| **R3-CMD** | Custom install commands | `setup.py` `cmdclass` overrides |

## Which code is read

- Lifecycle scripts in your own `package.json`, plus `setup.py` and `build.rs`.
- The source of your own Rust procedural macros, which the compiler runs on every build. The code
  of downloaded crates is not read.
- The same for every package already in `node_modules`, and `.pth` startup files in
  virtual environments.
- The files those commands run, the files *those* import, and the scripts they start
  with `child_process`, `subprocess` or a shell, up to 60 files.
- The project's own modules that `setup.py` imports.
- A build backend inside the project, named with `backend-path` in `pyproject.toml`, and the build hooks of
  Hatch (`hatch_build.py`), Poetry (`[tool.poetry.build] script`) and PDM (`pdm_build.py`). A build runs these
  the way it runs `setup.py`.
- Commands inside `binding.gyp`, which npm runs when a package has no install script.
- The main file of each installed npm package and the `__init__.py` of Python packages.
  They run on first use. Ordinary library code lives there, so only signs that no library
  shows count: hidden code, a remote shell, someone's private webhook.

If a lockfile says a package has an install script that is not on disk, the report
lists it as not covered. Run `npm ci --ignore-scripts` and scan again to read it.

Some signs count on their own because real attacks ship this way: code processed by an
obfuscator, a large encoded block next to `eval` or `exec`, a hook that loads a bundle
over 500 KB, Windows tools such as `rundll32`, and a `.pth` file that starts a program.
[Evidence](../EVIDENCE.md#real-malware) shows how often this works.

## Calibration: why single signals are conservative

Each of B1–B3 alone is frequently **innocent**: telemetry pings, a native module
downloading a prebuilt binary, a tool reading one config value. If Stowscan
screamed CRITICAL at every install-time network call, it would be uninstalled
within a week. So single behavioral signals are usually **MEDIUM**, and CRITICAL
is reserved for the **combination**:

> Install-time network access **plus** bulk environment harvesting in the same
> script is the classic exfiltration shape — B7 escalates it straight to
> CRITICAL / P0, even though each half alone is often benign.

A few behaviors are dangerous enough on their own to be
[P0-alone](../architecture/risk-model.md) at HIGH confidence — credential-path
access (B3), an embedded program (B5) and persistence (B6) — because there is no common
benign reason for an *install hook* to do them. `chmod +x` alone is only MEDIUM: every
package that ships a native binary does it.

## The decoded-payload inspector (B5)

Obfuscation often hides a binary in a base64 (or otherwise encoded) string. B5
decodes such literals **in memory** and inspects only the **magic bytes** — the
first few bytes that identify an executable format (ELF `\x7fELF`, PE `MZ`,
Mach-O). It never writes or runs the decoded content. A blob that decodes to a
harmless marker is ignored; a blob that decodes to an executable header is a
strong payload-drop signal.

## Safety of Stowscan's own repository

Stowscan detects this malware; the repository contains **none**. Every fixture is
a **benign mimic** — a `postinstall` that `console.log`s `"simulated-network-
call"`, a base64 blob that decodes to `HARMLESS FIXTURE …` — enforced by
`tests/test_inertness_guard.py`, which fails the build on any functional network
code, credential read, `eval`/`exec` of decoded content, or a base64 blob that
decodes to anything but the marker. See
[Stowscan's own security](../THREAT_MODEL.md).
