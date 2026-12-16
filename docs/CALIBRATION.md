# Calibration

A scanner that cries wolf gets switched off. These are the false alarms measured on
version 0.2.0 in December 2026, with the limits of each measurement.

## Package names

`tools/build_data.py` takes the most popular packages from public rankings. The top
of each list ships with Stowaway. The next 1,000 to 5,000 names are kept aside in
`benchmarks/data/`: real, popular packages the matcher has never seen. Each one that
gets flagged is a false alarm.

| Ecosystem | Names | HIGH (P1) | MEDIUM | LOW | Would fail at P1 |
|---|---:|---:|---:|---:|---:|
| npm | 5,000 | 5 | 78 | 43 | 0.10% |
| PyPI | 5,000 | 9 | 132 | 57 | 0.18% |
| Cargo | 1,000 | 1 | 40 | 14 | 0.10% |
| Go | 1,000 | 0 | 1 | 2 | 0.00% |

**Limits.** These names are still fairly popular. A project with many obscure
dependencies will see more. The sets were looked at while the matcher was being
tuned, so they are not a blind test.

```sh
python benchmarks/run_accuracy.py
```

The same script changes popular names the way a typist would and checks that the
matcher notices. It finds all of them, which is expected because the matcher is built
to find exactly those edits. Treat it as a test of the code, not as a detection rate.

## Install scripts

1,594 npm packages were installed from the registry with scripts disabled, then
scanned. They were chosen to include many packages with install scripts.

| Priority | Packages | Why |
|---|---:|---|
| P0 | 0 | |
| P1 | 3 | `bun`, `chromedriver`, `ngrok`: each downloads a program while installing |
| P2 | 6 | One signal each, such as using the network |

The P1 results describe what those packages really do, and they are still false
alarms if you trust them. The rules were tuned on this set, so a different selection
may do worse. A further 233 installed Python packages gave no findings.

## Real projects

The manifests and lockfiles in the top folder of 12 well-known projects:

| Result | Projects |
|---|---|
| No findings | core (Home Assistant), Django, FastAPI, Flask, Next.js, React, Tokio, Vite |
| One or two findings, none above P2 | Grafana (94), Ruff (95), Superset (95), VS Code (95) |

Only the top folder was scanned, and these projects were also used for tuning.

```sh
python benchmarks/run_calibration.py path/to/project another/project
```

## What this does not show

How much real malware Stowaway catches. The test suite proves that each rule fires on
harmless imitations of known attacks. That shows the rules work as designed, not how
they do against an attacker who adapts. Measuring that needs a public set of real
malicious packages and a comparison with other tools, which has not been done.

## Report a false alarm

Please open a
[false positive report](https://github.com/mk12002/Stowaway/issues/new/choose). They
are treated as bugs.
