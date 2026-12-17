# Hunting for new malware

Stowscan can look through packages published in the last hours, before anyone has
reported them.

**These packages may be live malware.** Use two containers, as below: one downloads and
never opens a package, the other opens them without a network. Nothing is run.

```sh
docker volume create samples

docker run --rm --cap-drop ALL --read-only -v samples:/samples -v "$PWD/tools:/t:ro" \
  python:3.13-slim python /t/watch_registries.py fetch --out /samples --limit 2000

mkdir -p results
docker run --rm --network none --cap-drop ALL --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=3g -e PYTHONPATH=/src -e PYTHONDONTWRITEBYTECODE=1 \
  -v samples:/samples:ro -v "$PWD/src:/src:ro" -v "$PWD/tools:/t:ro" \
  -v "$PWD/results:/results" python:3.13-slim \
  python /t/watch_registries.py scan --samples /samples --out /results

docker volume rm samples
```

It prints every package rated P0 or P1. `results/watch.json` has the file, line and code
for each finding.

## Before you report

A finding is a lead. Most new packages with a P1 are odd, not hostile.

1. Read the code. Say what it does, in one sentence, and which line does it.
2. Rule out the innocent reasons: a download of the project's own program, usage
   statistics, or a security researcher's test that says so.
3. Check whether it is known already, at [osv.dev](https://osv.dev).

## Where to report

| Where | How |
|---|---|
| npm | "Report malware" on the package's page |
| PyPI | "Report project as malware" on the project's page |
| A flaw in someone's repository | Its Security tab, "Report a vulnerability", or the address in its `SECURITY.md` |

Report first and publish later. Name a project in public only when it is fixed or
removed, and do not test a flaw on someone else's systems.
