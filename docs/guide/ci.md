# Continuous integration

## GitHub Actions

Check what a pull request changes, and fail it at P1 or worse:

```yaml
name: stowaway
on: pull_request
permissions:
  contents: read
  pull-requests: write        # only for `comment`
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mk12002/Stowaway@v0.2.0
        with:
          base: ${{ github.event.pull_request.base.sha }}
          fail-on: P1
          comment: true
```

Pin the action to a full commit hash for real use. Stowaway's own R8-PIN rule will
remind you.

| Input | Default | Effect |
|---|---|---|
| `path` | `.` | Folder to scan |
| `base` | none | Commit to compare with. Without it, the whole project is scanned |
| `fail-on` | `P1` | Fail at or above this priority; empty never fails |
| `config` | none | Path to a `stowaway.toml` |
| `args` | none | More command-line options, one per line |
| `comment` | `false` | Post the report on the pull request and keep it updated |
| `github-token` | the job's token | Used only for the comment |

Outputs are `exit-code`, `sarif-file`, `json-file` and `markdown-file`. The report
also appears in the job summary.

The action runs from its own files with the runner's Python (3.11 or newer). It
installs nothing. It uses the network only to fetch the base commit if your
checkout lacks it, and to post the comment.

!!! warning "Config files in public repositories"
    A pull request can edit a `stowaway.toml` in the repository and so relax the
    check that judges it. In a public repository, set options through `args`.

Pull requests from forks get a read-only token, so the comment is skipped with a
warning. The check still runs. Do not switch to `pull_request_target` to get
around this.

### Code scanning

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: mk12002/Stowaway@v0.2.0
    id: stowaway
    with:
      fail-on: ""
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: ${{ steps.stowaway.outputs.sarif-file }}
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/mk12002/Stowaway
    rev: v0.2.0
    hooks:
      - id: stowaway
```

## Any other CI

```sh
pip install git+https://github.com/mk12002/Stowaway@v0.2.0
git fetch origin main
stowaway diff origin/main --fail-on P1 --format text,sarif,markdown --out reports
```

## Docker

```sh
docker build -t stowaway https://github.com/mk12002/Stowaway.git
docker run --rm --network none -v "$PWD:/src:ro" stowaway scan
```

`--network none` is optional. It shows that a scan needs no network.

## Read install scripts before they run

A lockfile says that a package has an install script, not what it does. To check
the code itself, install without running anything, scan, then run the scripts:

```sh
npm ci --ignore-scripts
stowaway scan --fail-on P1
npm rebuild
```

## Accept what you have reviewed

```sh
stowaway scan --write-baseline .stowaway-baseline.json
# edit the reason of each entry, then commit the file
stowaway scan --baseline .stowaway-baseline.json --fail-on P1
```

A baseline entry covers the content you reviewed. If the script or lockfile entry
changes, the finding returns.
