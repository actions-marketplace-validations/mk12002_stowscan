# Checking changes and names

## A package file

```sh
npm pack some-package && stowscan some-package-1.0.0.tgz
pip download --no-deps --no-binary :all: some-package && stowscan some_package-1.0.0.tar.gz
```

This looks inside a package before it is installed. `npm pack` runs nothing from the
package. `pip download` of a source package can run its `setup.py` to read its metadata,
so for a suspicious one download the file from its page on PyPI instead.

Stowscan reads `.tgz`, `.tar.gz`, `.whl`, `.crate` and `.zip`. It unpacks into a temporary
folder, writes no links and nothing outside it, limits the unpacked size, and
deletes the folder afterwards. The dependencies of the package are not downloaded.

## `stowscan diff`

```sh
stowscan diff origin/main              # working tree against a branch
stowscan diff v1.2.0 --head v1.3.0     # two commits
stowscan diff origin/main services/api # one folder
```

The report has two parts: the locked packages that were added, removed or changed,
and the findings the older state did not have. Problems that were already there are
left out, so a project with old findings can adopt this without cleaning up first.

Four checks exist only here:

| Rule | Meaning |
|---|---|
| `D-HASH` | A package kept its version but its contents changed. Registries do not allow that. |
| `D-SCRIPT` | A package now runs code at install. Recent npm worms spread this way. |
| `D-ALLOW` | The change lets one more package run its install script, or lets any version of it do so. |
| `D-SOURCE` | A package now downloads from another host. |

The older commit is read straight from git's object store into a temporary folder.
Nothing is checked out, and no hook or filter from the repository runs.

In CI, make sure the base commit is present: `git fetch origin main`, or
`fetch-depth: 0` in `actions/checkout`. The GitHub Action handles this itself.

`diff` does not read `node_modules`, so it can say that a package gained an install
script but not what the script does. Add `--contents` for that; see [below](#stowscan-compare).

## `stowscan compare`

```sh
stowscan compare old-1.0.15.tgz new-1.0.16.tgz     # two files; offline
stowscan compare npm:axios@1.13.0 1.13.1           # downloads both releases
stowscan compare pypi:requests==2.31.0 2.32.0
stowscan compare cargo:serde@1.0.200 1.0.210
```

A hijacked package keeps its name, its README and almost all of its code. What changes is small. `compare` reads
**all** code of both releases, not only what runs at install, and reports what the new one can do that the old one
could not:

| Rule | The new release |
|---|---|
| `U-INSTALL` | runs code at install, or another command than before |
| `U-HIDDEN` | hides code: decodes and runs text, was obfuscated, or stands far to the right behind hundreds of spaces |
| `U-SECRET`, `U-TOKEN` | reads places with credentials, the whole environment, or one more secret variable |
| `U-DROP`, `U-SHELL`, `U-STAY` | contacts a drop point, can take over the machine, or starts itself again after a restart |
| `U-PUBLISH` | can publish packages, as worms do |
| `U-MAIL`, `U-HOST` | names an e-mail recipient or a host that no file of the old release named |
| `U-NET`, `U-RUN`, `U-CODE`, `U-WALLET`, `U-BINARY`, `U-MACHINE` | uses the network, other programs, `eval`, crypto wallets, compiled code or the machine's name for the first time |
| `U-DEP` | needs a new package; more serious when hardly anybody else uses it |
| `U-ORIGIN` | was published without the provenance the old one had, or by another account |

New code at install together with hidden code, stolen secrets, a drop point or a remote shell is **P0**. Most updates give
no finding at all.

**Every updated package of a pull request:**

```sh
stowscan diff origin/main --contents
```

This downloads the old and the new release of up to 60 changed packages from npm, PyPI or crates.io, and scans packages that
are new.

**What it downloads, and what it sends.** Only a named release and `--contents` use the network. The registry sees the package
name and version, nothing else. Packages with your `--internal-prefix`, or that the lockfile takes from another host, are
never looked up; they are listed as not covered. Each file is checked against the registry's hash. Nothing is installed or run. That
is safer than `pip download`, which can run a package's `setup.py`.

**Limits.** Code is matched as text, not executed or followed. Code that is only fetched later stays invisible, and so
does what compiled programs do. For PyPI one file is compared, a wheel if there is one; the note names it. An attacker who
adds nothing new, for example by sending data to a host the package already used, is not seen.

## `stowscan check`

```sh
stowscan check npm lodash expresz @types/node@22.0.0
stowscan check pypi requests==2.32.0 --strict
```

| Verdict | Meaning | Exit code |
|---|---|---|
| `malicious` | In a known-malware dataset | 1 |
| `suspicious` | Looks like a slip for a popular name, or matches your internal prefix | 1 |
| `unknown` | Not widely used. Confirm it exists and is the one you want | 0, or 1 with `--strict` |
| `known` | Widely used, or from an owner who publishes widely used packages | 0 |

The check is offline, so `unknown` covers both a real package few people use and a
name that does not exist.
