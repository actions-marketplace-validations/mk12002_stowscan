# Configuration

Every setting works on the command line. To keep them in a file, copy
[`examples/stowaway.toml`](https://github.com/mk12002/Stowaway/blob/main/examples/stowaway.toml)
and pass it:

```sh
stowaway scan --config stowaway.toml
```

Stowaway never applies a `stowaway.toml` it finds in a project by itself, because
the project may be the attacker's. It tells you when it sees one.

| Setting | Type | Same as |
|---|---|---|
| `internal-prefixes` | list | `--internal-prefix` |
| `trusted-registries` | list | `--trusted-registry` |
| `exclude` | list | `--exclude` |
| `ignore-rules` | list | `--ignore-rule` |
| `ecosystems` | list | `--ecosystems` |
| `fail-on` | text | `--fail-on` |
| `baseline` | path, relative to the file | `--baseline` |
| `corpus` | path, relative to the file | `--corpus` |
| `require-complete` | true/false | `--require-complete` |

Lists in the file and on the command line are added together, except
`ecosystems`, where the command line wins. It also wins for single values. An
unknown setting is an error, so a typo cannot quietly weaken a check.

## Private packages

```sh
stowaway scan --internal-prefix @acme/ --internal-prefix acme- \
              --trusted-registry npm.acme.example
```

With a prefix set, an internal name that is not locked to a private registry is
P0. Without one, Stowaway can only guess from words such as `internal`, and
reports those at low confidence.

## Malware data

A snapshot of known-malicious names ships with each release. `stowaway update`
downloads a newer one:

| Source | Covers | Download |
|---|---|---|
| `datadog` (default) | npm, PyPI | about 2 MB |
| `osv` | npm, PyPI, Cargo, Go | npm alone is over 200 MB |

```sh
stowaway update
stowaway update --source osv --ecosystems pypi,cargo,go
```

Files go to `%LOCALAPPDATA%\stowaway` on Windows and `~/.local/share/stowaway`
elsewhere. Set `STOWAWAY_DATA_DIR` to choose another folder, for example one that
is copied into an air-gapped network.

## Popular-package lists

Typosquat checks compare against lists of popular names. To use your own, put
`npm.txt`, `pypi.txt`, `cargo.txt` or `go.txt` in a folder and pass `--corpus`.
One name per line, most popular first: the first 5,000 are treated as names worth
imitating, and all of them as legitimate.
