# Evidence

What Stowscan claims, how each claim was tested, and where the tests fall short.
The scans of real malicious packages and of popular projects were run on version 0.2.0 in
December 2026. The three pictures under "Attacks on a repository" were made again with 0.3.0.
All pictures are drawn from real command output by `tools/build_screenshots.py`, with long
lines shortened, and most show the version in the first line.

| Claim | How it was tested | Result |
|---|---|---|
| Catches malware nobody has reported | 1,200 real malicious packages kept aside while the rules were written | [84% to 95% of those that run code at install](#real-malware) |
| Stays quiet on good packages | 737 popular packages, also kept aside | [7 rated P1 or worse (0.9%)](#clean-packages) |
| Finds new malware | 6,687 newly published packages from npm and PyPI | [One P0, and it was malware](#newly-published-packages) |
| Useful on real projects | 30 well-known repositories | [No P0](#well-known-projects) |
| Sees attacks on a repository | Four reproducible attacks | [All caught](#attacks-on-a-repository) |
| Tells a hijacked update from an ordinary one | 112 hijacked npm releases against the ones before, and 331 ordinary updates | [104 of 112 and 1 of 331 rated P0 or P1](#hijacked-updates) |
| Safe to point at hostile files | Attacks on the scanner itself | [Several holes found and closed](#attacks-on-stowscan-itself) |
| Uses no network | Tests that disable sockets; containers without a network | [Passes](#offline-and-never-running-code) |

## Real malware

The samples come from Datadog's public
[malicious-software-packages dataset](https://github.com/DataDog/malicious-software-packages-dataset).
One version was taken per package name. The names were split in two by hash: one half
to improve the rules, the other half only to score them.

**The known-malware list was switched off.** Every one of these names is on it, so
leaving it on would have scored close to 100% and proved nothing. These numbers show
what the rules see in a package that nobody has reported yet.

These figures were measured before the last rule changes, which came from the
[search of new packages](#newly-published-packages).

Packages from the held-out half that **run code at install**:

| Group | Packages | P0 | P1 or worse | Any finding |
|---|---:|---:|---:|---:|
| npm, hijacked packages | 313 | 100 (32%) | **297 (95%)** | 311 (99%) |
| npm, malicious from the start | 237 | 142 (60%) | **201 (85%)** | 216 (91%) |
| PyPI, malicious from the start | 370 | 96 (26%) | **309 (84%)** | 338 (91%) |

All packages from the held-out half, including those that do nothing at install:

| Group | Packages | P1 or worse | Any finding |
|---|---:|---:|---:|
| npm, hijacked packages | 400 | 322 (81%) | 336 (84%) |
| npm, malicious from the start | 399 | 226 (57%) | 241 (60%) |
| PyPI, malicious from the start | 400 | 312 (78%) | 342 (86%) |

A further PyPI group of hijacked packages held a single sample, which was caught.

### Counting each payload once

A campaign puts the same code into hundreds of packages. One payload accounts for 113
of the 313 hijacked npm packages. Counting every distinct payload once gives a harder
test:

| Group | Distinct payloads | P1 or worse | Any finding |
|---|---:|---:|---:|
| npm, hijacked packages | 36 | 20 (56%) | 34 (94%) |
| npm, malicious from the start | 224 | 196 (88%) | 211 (94%) |
| PyPI, malicious from the start | 340 | 279 (82%) | 308 (91%) |

### What it looks like

The Nx attack of August 2025, which searched developer machines for credentials:

![Scan of @nx/workspace 21.5.0: P0, reads .npmrc and edits shell startup files](images/malware-nx.svg)

`debug` 4.4.2, hijacked in September 2025, and `synckit` 0.11.9, hijacked in July 2025:

![Scans of debug 4.4.2, rated P1, and synckit 0.11.9, rated P0](images/malware-debug-synckit.svg)

`--ignore-rule R6` switches the known-malware list off. Without it, the first line of
each report says that the version is known malware. All three come from the held-out
half.

### What it misses

- **Packages that do nothing at install.** Many npm samples are spam, or wait until
  their code is used. Stowscan reads only the main file of a package for that, and
  only for signs no ordinary library shows.
- **Payloads placed in a dependency.** When the attacker only adds a new, ordinary
  looking dependency, that package must be scanned as well. This is how `axios` 1.14.1
  worked; a scan gives no finding with the list switched off. [`compare`](#hijacked-updates) does.
- **Code that looks ordinary.** A script that copies or deletes files is not flagged.

### Limits of this test

- Both halves come from the same campaigns, so the held-out half is not a set of
  unseen attackers. Expect lower numbers against a new technique.
- The dataset holds what earlier scanners found, much of it with GuardDog. Malware that
  nobody detects is missing from it.
- 64 of the 2,001 selected packages in this half were not scanned: 54 because they were
  over 4 MB, 9 because the download was cut short, and 1 because it crashed Stowscan.
- **The tables show the first and only scoring.** It exposed that crash and a few false
  alarms, which were fixed afterwards. With the fixes, one more malicious package is
  caught and three fewer clean ones are flagged. The result files hold this later run.
- No other scanner was run on the same files, so this is not a ranking.

Results for every package: [held-out half][test-csv], [tuning half][dev-csv].

[test-csv]: https://github.com/mk12002/stowscan/blob/main/benchmarks/results/detection-test.csv
[dev-csv]: https://github.com/mk12002/stowscan/blob/main/benchmarks/results/detection-dev.csv

## Hijacked updates

`stowscan compare` was measured with 0.3.0 on 26 December 2026. A hijacked release was compared with the last clean release that
is still on the registry. The samples are the `compromised_lib` part of Datadog's dataset: real packages that attackers took
over between December 2024 and October 2026. Up to five packages were taken for each day on which samples were collected, so that no single
campaign dominates. Ordinary updates are two neighboring releases of popular packages, chosen at random from the last twelve.

The rules were adjusted on one half of the releases and then frozen. This is the other half:

| Unseen releases | Compared | P0 | P1 | P2 | P3 | Nothing | **P0 or P1** |
|---|---|---|---|---|---|---|---|
| Hijacked, npm | 104 | 65 | 39 | 0 | 0 | 0 | **104 (100%)** |
| Ordinary, npm | 331 | 0 | 1 | 1 | 22 | 307 | **1 (0.3%)** |
| Ordinary, PyPI | 147 | 0 | 0 | 3 | 4 | 140 | **0 (0%)** |

- Every hijacked release that could be compared was rated P0 or P1. Counting the 8 that could not be
  compared against the result, that is 104 of 112 (93%).
- Another 8 hijacked and 22 ordinary (9 npm, 13 PyPI) updates could not be compared, mostly because there was
  only one release, it was too large, or one side was a wheel and the other a source archive.
- **No hijacked PyPI release is in this half.** The dataset holds too few, so the npm figure is a result for npm only.
- The half the rules were adjusted on gives 105 of 108 hijacked npm releases (97%), 13 of 15 on PyPI (87%), and 0 of 336 ordinary
  npm updates.

- **The known-malware list was switched off**, for the reason given above.
- The registry's record of who published a release was not used for hijacked releases, because registries delete it. In real use it
  can only help.
- Both halves hold the same campaigns, and three packages appear in both with different releases, so expect less against a new technique.
- What is missed: in this held-out half, no hijacked release that could be compared went unrated — every one got P0 or P1.
  On the tuning half, the few that drop to P2/P3 are releases whose malware sits in one new dependency rather than in the
  package's own code; a P2 is shown but does not fail CI by default.
- What is flagged wrongly: `lodash.deburr` 4.0.0 is P1 and `domutils` 4.1.0 is P2, each because the new release began to
  need a package that is not in the lists of popular ones.

An attacker who adds no new ability is not found, for example one who sends data to a host the package already used.

The script is [`benchmarks/run_updates.py`](https://github.com/mk12002/stowscan/blob/main/benchmarks/run_updates.py), and the result for
each release is in
[`benchmarks/results/updates.csv`](https://github.com/mk12002/stowscan/blob/main/benchmarks/results/updates.csv). It reads the samples
in memory only.

## Clean packages

Popular packages that are not on the bundled lists, newest release, held-out half:

| Group | Packages | P0 | P1 or worse | Any finding |
|---|---:|---:|---:|---:|
| npm | 373 | 0 | 3 (0.8%) | 13 (3.5%) |
| PyPI | 364 | 1 (0.3%) | 4 (1.1%) | 46 (12.6%) |

The P0 was `pygdal`, whose setup script silences compiler output in a way that looked
like a remote shell. Two npm alarms came from an embedded WebAssembly module. These
three are fixed. The other four remain: one name close to a popular one (`path2`), one
module that does run hidden code (`fintech`), and two setup scripts that use the network.

Among 1,594 installed npm packages, chosen to include many install scripts, none is P0
and three are P1: `bun`, `chromedriver` and `ngrok`, which download a program while
installing. More on false alarms is in [Calibration](CALIBRATION.md).

## Newly published packages

On 16 December 2026 the most recent packages were downloaded from npm (3,290) and PyPI
(3,397), and scanned without running them. Larger packages, over 0.5 MB, were left out.

| Priority | Packages |
|---|---:|
| P0 | 1 |
| P1 | 17 |
| P2 | 92 |
| P3 or nothing | 6,577 |

The one P0 is malware: `bootstrapper-takata`, published nine hours earlier, sends the name of
the computer and the home folder out through DNS lookups. Amazon had already reported it
([MAL-2026-21930](https://osv.dev/vulnerability/MAL-2026-21930)), so this was an
independent find and not the first one. For the 17 at P1 the flagged code was checked. None of it was
hostile: most download a program while installing, or depend on code outside the registry.
One package is obfuscated and cannot be cleared by reading.

**This was not a blind test.** In the first run the malware was only P2, and an ordinary
module called `setup.py` was the only P0. Both were corrected, and the table shows the
second run.

A second search, for names and descriptions typical of dependency confusion, found
packages that send data out while installing and that no public database lists. They are
being reported to npm and will be named here once they are gone.

The `.github` folders of 2,281 popular repositories were scanned as well. 24 workflows ask
for a pull request's code with elevated rights. Each one that was read either has a check
in front of it or is stopped by GitHub's own guard, so Stowscan now takes both into account.

You can repeat this: [Hunting for new malware](guide/hunting.md).

## Well-known projects

The full repositories of 30 projects: alacritty, ansible, axios, bat, black, caddy,
celery, clap, codex, ESLint, Express, gin, httpx, Hugo, Jinja, LangChain, Nuxt, Poetry,
Prettier, Prometheus, pydantic, Remix, requests, ripgrep, Scrapy, serde, Storybook,
Svelte, Vue and webpack.

- None has a P0.
- 28 have nothing at P1.
- The other two have P1 findings in test or sample files. The report says so and
  suggests `--exclude`.
- Most scans take about a second. The slowest, webpack, takes 15.

![Scans of requests, score 100, and Express, score 99 with one note](images/live-clean.svg)

These projects were also used to remove false alarms, so treat this as a check, not as a
blind test.

## Attacks on a repository

Each picture is made from scratch by `python tools/build_screenshots.py`, so you can
run the attack yourself.

**A pull request that swaps one URL inside a lockfile.** No version changes, so a
reviewer sees nothing unusual.

![stowscan diff reports P0: the entry for lodash installs lodash-utils-x instead](images/demo-diff.svg)

**A folder that runs code when you open it**, in VS Code or in a coding agent:

![Scan of a hostile folder: two files that start a script without asking, both P0](images/demo-open.svg)

**A package name an assistant got slightly wrong:**

![stowscan check: lodash is known, expresz and crossenv are suspicious](images/demo-check.svg)

**A package that hides its code outside the registry.** The 2026 TanStack and AntV
attacks added a dependency on a GitHub commit. `R5-OUTSIDE` reports that, from the
lockfile alone.

## Attacks on Stowscan itself

A scanner reads files written by attackers. Each of these was tried against Stowscan.
The marked ones worked at first and are now closed, with a test for each.

| Attack | Result |
|---|---|
| Git settings in the project that make `stowscan diff` run a command | **Worked.** Now git may not fetch or use any protocol |
| A file called `json.py` in the scanned folder | **Worked** with `python -m stowscan`. The folder is no longer searched for modules |
| A planted link at the report's path, to overwrite another file | **Worked.** Reports are written beside the target and then moved |
| A report folder that is a link to somewhere else | **Worked.** Refused with exit code 2 |
| A `git.exe` in the project, for `stowscan diff` on Windows | **Worked.** Git is taken only from absolute folders in `PATH` |
| An install script that names 15,000 files | **Took a minute.** At most 400 names are followed, and the report says so |
| A named pipe in place of `package.json` | **Hung.** Only regular files are read |
| A null byte or a 5,000-letter name where a file is named | **Crashed.** Treated as a missing file |
| Slow patterns, deep nesting, huge numbers, 300,000 locked packages | Finishes; the slowest took 31 seconds |
| Links to `/etc/passwd`, link loops, 3,000 nested folders | Refused or finished |
| Names that carry terminal codes, HTML, Markdown or @mentions | Shown as plain text |
| 6,000 damaged lockfiles and manifests, 561 projects with hostile file names | No crash |

The [threat model](THREAT_MODEL.md) explains each defense.

## Offline, and never running code

- A test scans every sample project with sockets disabled, and checks that only
  `update.py` and the optional `ai.py` can import networking. `compare` and `diff --contents` download through the first.
- All malware was scanned in a container with no network, where files cannot be
  executed.
- `setup.py` is parsed, not imported. Git is the only program Stowscan starts.

## The code

More than 600 tests cover 95% of the lines and branches. Types are checked with
mypy and workflows with zizmor. Stowscan has no runtime dependencies.

## Repeat it

You need Docker and about 2 GB. **The samples are live malware.** They stay
encrypted in a Docker volume, are unpacked only in memory in a container without a
network, and are never run.

```sh
docker volume create samples

# With network: download. Half an hour or more.
docker run --rm -v samples:/samples -v "$PWD/benchmarks:/b:ro" python:3.13-slim \
  python /b/fetch_samples.py --split test --limit 400 --out /samples

# Without network: scan. A few minutes.
mkdir -p results
docker run --rm --network none --cap-drop ALL --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=3g -e PYTHONPATH=/src -e PYTHONDONTWRITEBYTECODE=1 \
  -v samples:/samples:ro -v "$PWD/src:/src:ro" -v "$PWD/benchmarks:/b:ro" \
  -v "$PWD/results:/results" python:3.13-slim \
  python /b/run_detection.py --split test --samples /samples --out /results

docker volume rm samples
```

To see one sample, use the second command with
`python /b/show_sample.py --samples /samples/test debug synckit`.
The malware set is fixed to one commit. The clean packages are the newest releases, so
those numbers will drift.
