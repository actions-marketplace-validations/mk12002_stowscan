# Checking changes and names

## `stowaway diff`

```sh
stowaway diff origin/main              # working tree against a branch
stowaway diff v1.2.0 --head v1.3.0     # two commits
stowaway diff origin/main services/api # one folder
```

The report has two parts: the locked packages that were added, removed or changed,
and the findings the older state did not have. Problems that were already there are
left out, so a project with old findings can adopt this without cleaning up first.

Three checks exist only here:

| Rule | Meaning |
|---|---|
| `D-HASH` | A package kept its version but its contents changed. Registries do not allow that. |
| `D-SCRIPT` | A package now runs code at install. Recent npm worms spread this way. |
| `D-SOURCE` | A package now downloads from another host. |

The older commit is read straight from git's object store into a temporary folder.
Nothing is checked out, and no hook or filter from the repository runs.

In CI, make sure the base commit is present: `git fetch origin main`, or
`fetch-depth: 0` in `actions/checkout`. The GitHub Action handles this itself.

`diff` does not read `node_modules`, so it can say that a package gained an install
script but not what the script does.

## `stowaway check`

```sh
stowaway check npm lodash expresz @types/node@22.0.0
stowaway check pypi requests==2.32.0 --strict
```

| Verdict | Meaning | Exit code |
|---|---|---|
| `malicious` | In a known-malware dataset | 1 |
| `suspicious` | Looks like a slip for a popular name, or matches your internal prefix | 1 |
| `unknown` | Not widely used. Confirm it exists and is the one you want | 0, or 1 with `--strict` |
| `known` | Widely used, or from an owner who publishes widely used packages | 0 |

The check is offline, so `unknown` covers both a real package few people use and a
name that does not exist.
