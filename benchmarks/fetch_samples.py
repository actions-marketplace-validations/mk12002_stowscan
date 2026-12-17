#!/usr/bin/env python3
"""Download the packages that run_detection.py scans. Standard library only.

    python benchmarks/fetch_samples.py --split test --out /samples

Malware comes from the Datadog dataset, at the commit pinned below, and stays in
its encrypted archives: nothing is unpacked here. One version is taken per package
name, chosen by hash. Names whose hash is even form the `dev` split, which rules
may be tuned on. Odd names form `test`, which is for reporting only.

Clean packages are the held-out popular names in benchmarks/data, newest release,
from the registry, split the same way.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

COMMIT = "c8768edd47d395b07d04abf00476b2850aabe661"
REPO = "DataDog/malicious-software-packages-dataset"
GROUPS = (
    "npm/malicious_intent",
    "npm/compromised_lib",
    "pypi/malicious_intent",
    "pypi/compromised_lib",
    "npm/clean",
    "pypi/clean",
)
DATA = Path(__file__).parent / "data"
MAX_ARCHIVE = 4_000_000


def fetch(url: str) -> bytes:
    for attempt in range(4):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 404, 410):
                raise
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(2**attempt)
    raise OSError(f"could not download {url}")


def digest(text: str) -> int:
    return int(hashlib.sha256(text.encode()).hexdigest(), 16)


def choose(names: dict[str, list], split: str, limit: int) -> list:
    wanted = [n for n in names if digest(n) % 2 == (0 if split == "dev" else 1)]
    return [min(names[n], key=lambda x: digest(str(x))) for n in sorted(wanted, key=digest)[:limit]]


def malware(group: str, split: str, limit: int) -> list[tuple[str, str, str, str]]:
    api = f"https://api.github.com/repos/{REPO}"
    eco, kind = group.split("/")
    folders = json.loads(fetch(f"{api}/contents/samples/{eco}?ref={COMMIT}"))
    sha = next(f["sha"] for f in folders if f["name"] == kind)
    tree = json.loads(fetch(f"{api}/git/trees/{sha}?recursive=1"))
    names: dict[str, list] = {}
    for item in tree["tree"]:
        if item["path"].endswith(".zip") and item.get("size", 0) <= MAX_ARCHIVE:
            name, version = item["path"].rsplit("/", 2)[:2]
            names.setdefault(name, []).append((group, name, version, item["path"]))
    return choose(names, split, limit)


def clean(eco: str, split: str, limit: int) -> list[tuple[str, str, str, str]]:
    names = (DATA / f"holdout-{eco}.txt").read_text(encoding="utf-8").split()
    return choose({n: [(f"{eco}/clean", n, "", "")] for n in names}, split, limit)


def clean_archive(eco: str, name: str) -> tuple[str, bytes]:
    if eco == "npm":
        info = json.loads(
            fetch(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}/latest")
        )
        version, url, size = info["version"], info["dist"]["tarball"], 0
    else:
        info = json.loads(fetch(f"https://pypi.org/pypi/{name}/json"))
        files = sorted(info["urls"], key=lambda u: (u["packagetype"] != "sdist", u["size"]))
        version, url, size = info["info"]["version"], files[0]["url"], files[0]["size"]
    blob = fetch(url) if size <= MAX_ARCHIVE else b""
    if not blob or len(blob) > MAX_ARCHIVE:
        raise ValueError("archive too large")
    return version, blob


def download(job: tuple[tuple[str, str, str, str], Path]) -> dict:
    (group, name, version, path), out = job
    entry = {"group": group, "name": name, "version": version}
    target = out / hashlib.sha256(f"{group}/{name}".encode()).hexdigest()
    try:
        if path:
            base = f"https://raw.githubusercontent.com/{REPO}/{COMMIT}/samples/{group}/"
            if not target.exists():
                target.write_bytes(fetch(base + urllib.parse.quote(path)))
        else:
            entry["version"], blob = clean_archive(group.split("/")[0], name)
            target.write_bytes(blob)
        return {**entry, "file": target.name}
    except Exception as exc:  # one missing package must not end the run
        return {**entry, "error": f"{type(exc).__name__}: {exc}"[:200]}


def main() -> None:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--split", choices=("dev", "test"), default="dev")
    p.add_argument("--limit", type=int, default=300, help="packages per group")
    p.add_argument("--groups", default=",".join(GROUPS))
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    folder = args.out / args.split
    folder.mkdir(parents=True, exist_ok=True)
    jobs = []
    for group in args.groups.split(","):
        eco, kind = group.split("/")
        pick = clean if kind == "clean" else malware
        jobs += [
            (s, folder) for s in pick(eco if kind == "clean" else group, args.split, args.limit)
        ]
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        index = list(pool.map(download, jobs))
    (folder / "index.json").write_text(
        json.dumps({"commit": COMMIT, "samples": index}), encoding="utf-8"
    )
    print(
        f"{args.split}: {sum('file' in i for i in index)} of {len(index)} downloaded",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
