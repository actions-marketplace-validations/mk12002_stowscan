# Continuous integration

## GitHub Actions

Check what a pull request changes, and fail it at P1 or worse:

```yaml
name: stowscan
on: pull_request
permissions:
  contents: read
  pull-requests: write        # only for `comment`
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: mk12002/stowscan@v0.3.0
        with:
          base: ${{ github.event.pull_request.base.sha }}
          fail-on: P1
          comment: true
```

Pin the action to a full commit hash for real use. Stowscan's own R8-PIN rule will
remind you.

| Input | Default | Effect |
|---|---|---|
| `path` | `.` | Folder to scan |
| `base` | none | Commit to compare with. Without it, the whole project is scanned |
| `fail-on` | `P1` | Fail at or above this priority; empty never fails |
| `config` | none | Path to a `stowscan.toml` |
| `args` | none | More command-line options, one per line |
| `comment` | `false` | Post the report on the pull request and keep it updated |
| `github-token` | the job's token | Used only for the comment |

Outputs are `exit-code`, `sarif-file`, `json-file` and `markdown-file`. The report
also appears in the job summary.

The action runs from its own files with the runner's Python (3.11 or newer). It
installs nothing. It uses the network only to fetch the base commit if your
checkout lacks it, to post the comment, and with `--contents`.

### Read what the updates contain

```yaml
        with:
          base: ${{ github.event.pull_request.base.sha }}
          args: --contents
```

For each package the pull request updates, this downloads the old and the new release and reports what the new one can do that
the old one could not. It suits Dependabot and Renovate pull requests.
[What it finds and sends](diff-and-check.md#stowscan-compare).

!!! warning "Config files in public repositories"
    A pull request can edit a `stowscan.toml` in the repository and so relax the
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
  - uses: actions/checkout@v7
  - uses: mk12002/stowscan@v0.3.0
    id: stowscan
    with:
      fail-on: ""
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: ${{ steps.stowscan.outputs.sarif-file }}
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/mk12002/stowscan
    rev: v0.3.0
    hooks:
      - id: stowscan
```

## GitLab CI

```yaml
stowscan:
  image: python:3.12-slim
  variables:
    GIT_DEPTH: "0"
  before_script:
    - apt-get update -qq && apt-get install -y -qq git >/dev/null
    - pip install --quiet stowscan==0.3.0
  script:
    - |
      if [ -n "$CI_MERGE_REQUEST_DIFF_BASE_SHA" ]; then
        stowscan diff "$CI_MERGE_REQUEST_DIFF_BASE_SHA" --fail-on P1 --format all --out stowscan-report
      else
        stowscan scan --fail-on P1 --format all --out stowscan-report
      fi
  artifacts:
    when: always
    paths: [stowscan-report/]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

On a merge request this checks only what the change introduces.

## Any other CI

```sh
pip install stowscan==0.3.0
git fetch origin main
stowscan diff origin/main --fail-on P1 --format text,sarif,markdown --out reports
```

## Docker

```sh
docker build -t stowscan https://github.com/mk12002/stowscan.git
docker run --rm --network none -v "$PWD:/src:ro" stowscan scan
```

`--network none` is optional. It shows that a scan needs no network.

## Read install scripts before they run

A lockfile says that a package has an install script, not what it does. To check
the code itself, install without running anything, scan, then run the scripts:

```sh
npm ci --ignore-scripts
stowscan scan --fail-on P1
npm rebuild
```

## Accept what you have reviewed

```sh
stowscan scan --write-baseline .stowscan-baseline.json
# edit the reason of each entry, then commit the file
stowscan scan --baseline .stowscan-baseline.json --fail-on P1
```

A baseline entry covers the content you reviewed. If the script or lockfile entry
changes, the finding returns.
