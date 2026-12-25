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
script but not what the script does.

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
