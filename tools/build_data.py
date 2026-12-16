#!/usr/bin/env python3
"""Rebuild the bundled data files. MAINTAINER TOOL: this one uses the network.

    python tools/build_data.py corpus     # src/stowscan/data/popularity/*.txt
    python tools/build_data.py malware    # src/stowscan/data/malware/*.txt.gz

Nothing in `src/stowscan` imports this file, and scans never need it. Sources:

  npm    npm-high-impact (MIT), packages ordered by downloads
  pypi   hugovk/top-pypi-packages (MIT), top packages by monthly downloads
  cargo  crates.io API, ordered by all-time downloads
  go     packages.ecosyste.ms (CC-BY-SA-4.0), ordered by dependent repositories
  malware  DataDog malicious-software-packages-dataset (Apache-2.0)

Names past CORPUS_SIZE are written to benchmarks/data/holdout-<eco>.txt. They
are popular, real packages the scanner has never seen, which makes them an
honest false-positive test set (see benchmarks/run_accuracy.py).
"""

from __future__ import annotations

import io
import json
import re
import sys
import tarfile
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from stowscan.core.intel import parse_datadog_manifest, write_feed  # noqa: E402

POPULARITY = ROOT / "src" / "stowscan" / "data" / "popularity"
MALWARE = ROOT / "src" / "stowscan" / "data" / "malware"
HOLDOUT = ROOT / "benchmarks" / "data"
CORPUS_SIZE = {"npm": 10_000, "pypi": 10_000, "cargo": 4_000, "go": 4_000}
HOLDOUT_SIZE = 5_000
USER_AGENT = "popularity-corpus-builder/1.0"
DATADOG = (
    "https://raw.githubusercontent.com/DataDog/"
    "malicious-software-packages-dataset/main/samples/{eco}/manifest.json"
)


def get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def fetch_npm() -> list[str]:
    meta = json.loads(get("https://registry.npmjs.org/npm-high-impact/latest"))
    archive = tarfile.open(fileobj=io.BytesIO(get(meta["dist"]["tarball"])))
    member = archive.extractfile("package/lib/top-download.js")
    assert member is not None
    return re.findall(r"^\s*'([^']+)',?$", member.read().decode(), re.MULTILINE)


def fetch_pypi() -> list[str]:
    url = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
    return [row["project"] for row in json.loads(get(url))["rows"]]


def fetch_cargo() -> list[str]:
    names: list[str] = []
    for page in range(1, 51):
        data = json.loads(
            get(f"https://crates.io/api/v1/crates?sort=downloads&per_page=100&page={page}")
        )
        names += [crate["name"] for crate in data["crates"]]
        time.sleep(1)  # crates.io asks crawlers for at most one request a second
    return names


def fetch_go() -> list[str]:
    names: list[str] = []
    base = "https://packages.ecosyste.ms/api/v1/registries/proxy.golang.org/package_names"
    for page in range(1, 6):
        names += json.loads(
            get(f"{base}?sort=dependent_repos_count&order=desc&per_page=1000&page={page}")
        )
        time.sleep(1)
    return names


def existing(eco: str) -> list[str]:
    lines = (POPULARITY / f"{eco}.txt").read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")]


def build_corpus() -> None:
    stamp = datetime.now(UTC).strftime("%Y.%m.%d")
    HOLDOUT.mkdir(parents=True, exist_ok=True)
    for eco, fetch in (("npm", fetch_npm), ("pypi", fetch_pypi), ("cargo", fetch_cargo), ("go", fetch_go)):
        fetched = list(dict.fromkeys(fetch()))
        size = CORPUS_SIZE[eco]
        if len(fetched) < size // 2:
            raise SystemExit(f"{eco}: source returned only {len(fetched)} names; refusing to shrink")
        holdout = fetched[size : size + HOLDOUT_SIZE]
        # Names curated earlier stay known even if they left the top list. A
        # name that moved to the holdout must not leak in through that door.
        keep = [n for n in existing(eco) if n not in set(holdout)]
        names = list(dict.fromkeys(fetched[:size] + keep))
        header = f"# corpus-version: {stamp}\n# {eco}: most popular first. Built by tools/build_data.py\n"
        (POPULARITY / f"{eco}.txt").write_text(
            header + "\n".join(names) + "\n", encoding="utf-8", newline="\n"
        )
        if holdout:
            (HOLDOUT / f"holdout-{eco}.txt").write_text(
                "\n".join(holdout) + "\n", encoding="utf-8", newline="\n"
            )
        print(f"{eco}: {len(names)} names, {len(holdout)} held out")


def build_malware() -> None:
    MALWARE.mkdir(parents=True, exist_ok=True)
    for eco in ("npm", "pypi"):
        entries = parse_datadog_manifest(get(DATADOG.format(eco=eco)))
        if len(entries) < 1000:
            raise SystemExit(f"{eco}: only {len(entries)} entries; refusing to shrink the feed")
        write_feed(MALWARE / f"{eco}.txt.gz", entries, source="datadog")
        print(f"{eco}: {len(entries)} known-malicious names")


if __name__ == "__main__":
    actions = {"corpus": build_corpus, "malware": build_malware}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        raise SystemExit(__doc__)
    actions[sys.argv[1]]()
