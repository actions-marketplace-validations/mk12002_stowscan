#!/usr/bin/env python3
"""Hunt for new malware: fetch the newest npm and PyPI packages, then scan them.

    python tools/watch_registries.py fetch --out /samples --limit 2000
    python tools/watch_registries.py scan --samples /samples --out /results

The two steps are separate so that each can run in its own container: `fetch` needs
the network and never opens a package, `scan` opens packages and needs no network.
docs/guide/hunting.md has the exact commands. New packages may be live malware.

A finding is a lead, not proof. Read the code before you report anyone, and report
to the registry, not in public.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xmlrpc.client
from pathlib import Path

NPM_FEED = "https://replicate.npmjs.com"
MAX_ARCHIVE = 5_000_000
NEW_REVISION = 4  # an npm document with few revisions belongs to a new package


def get(url: str) -> bytes:
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read(MAX_ARCHIVE * 8)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 404, 410, 451):
                raise
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(2**attempt)
    raise OSError(f"could not download {url}")


def newest_npm(limit: int, window: int) -> list[str]:
    since = json.loads(get(f"{NPM_FEED}/"))["update_seq"] - window
    names: dict[str, None] = {}
    while True:
        page = json.loads(get(f"{NPM_FEED}/_changes?limit=5000&since={since}"))
        for row in page["results"]:
            revision = int(row["changes"][0]["rev"].split("-")[0])
            names.pop(row["id"], None)
            if revision <= NEW_REVISION and not row.get("deleted"):
                names[row["id"]] = None
        if len(page["results"]) < 5000:
            return list(names)[-limit:]
        since = page["last_seq"]


def newest_pypi(limit: int, window: int) -> list[str]:
    server = xmlrpc.client.ServerProxy("https://pypi.org/pypi")
    last = int(str(server.changelog_last_serial()))
    names: dict[str, None] = {}
    for start in range(last - window, last, 40_000):
        rows = server.changelog_since_serial(start)
        for name, _version, _when, action, serial in rows:  # type: ignore[union-attr,misc]
            if action == "create" and int(str(serial)) <= start + 40_000:
                names[str(name)] = None
        time.sleep(2)
    return list(names)[-limit:]


def locate(eco: str, name: str) -> tuple[str, str, int]:
    """Version, download address and size of the newest release."""
    if eco == "npm":
        data = json.loads(get(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}/latest"))
        return data["version"], data["dist"]["tarball"], int(data["dist"].get("unpackedSize") or 0) // 3
    data = json.loads(get(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json"))
    files = sorted(data["urls"], key=lambda f: (f["packagetype"] != "sdist", f["size"]))
    if not files:
        raise ValueError("no files")
    return data["info"]["version"], files[0]["url"], files[0]["size"]


def fetch_one(job: tuple[str, str, Path, int]) -> dict:
    eco, name, out, biggest = job
    row = {"ecosystem": eco, "name": name}
    try:
        version, url, size = locate(eco, name)
        row |= {"version": version, "url": url}
        if not url.startswith(("https://registry.npmjs.org/", "https://files.pythonhosted.org/")):
            raise ValueError("unexpected download host")
        if size > biggest:
            raise ValueError("too large")
        blob = get(url)
        if len(blob) > MAX_ARCHIVE:
            raise ValueError("too large")
        suffix = re.search(r"\.(tgz|tar\.gz|tar\.bz2|whl|zip)$", url)
        file = hashlib.sha256(blob).hexdigest() + (suffix.group(0) if suffix else ".tar.gz")
        (out / file).write_bytes(blob)
        row |= {"file": file, "sha256": file[:64]}
    except Exception as exc:  # a package can vanish between the feed and the download
        row["error"] = f"{type(exc).__name__}: {exc}"[:160]
    return row


def fetch(args: argparse.Namespace) -> None:
    args.out.mkdir(parents=True, exist_ok=True)
    biggest = int(args.max_mb * 1_000_000)
    jobs = [("npm", n, args.out, biggest) for n in newest_npm(args.limit, args.npm_window)]
    jobs += [("pypi", n, args.out, biggest) for n in newest_pypi(args.limit, args.pypi_window)]
    rows = []
    with concurrent.futures.ThreadPoolExecutor(24) as pool:
        for row in pool.map(fetch_one, jobs):
            rows.append(row)
            if len(rows) % 500 == 0:
                print(f"{len(rows)} of {len(jobs)}", flush=True)
                (args.out / "index.json").write_text(json.dumps(rows), encoding="utf-8")
    (args.out / "index.json").write_text(json.dumps(rows), encoding="utf-8")
    print(f"{sum('file' in r for r in rows)} of {len(rows)} downloaded")


def scan_one(job: tuple[dict, Path]) -> dict:
    from stowscan.archive import scan_archive

    row, folder = job
    if "file" not in row:
        return row
    try:
        report = scan_archive(folder / row["file"], CORPUS)
        counts = report.priority_counts()
        row["priority"] = next((p for p in ("P0", "P1", "P2", "P3") if counts[p]), "")
        row["findings"] = [
            [f.rule_id, f.message, f"{f.evidence.file_path}:{f.evidence.line}", f.evidence.snippet] for f in report.findings
        ]
    except Exception as exc:
        row["error"] = f"{type(exc).__name__}: {exc}"[:160]
    return row


CORPUS = None


def _load() -> None:
    from stowscan.core.corpus import load_corpus

    global CORPUS
    CORPUS = load_corpus()


def scan(args: argparse.Namespace) -> None:
    rows = json.loads((args.samples / "index.json").read_text(encoding="utf-8"))
    with concurrent.futures.ProcessPoolExecutor(args.workers, initializer=_load) as pool:
        done = list(pool.map(scan_one, [(r, args.samples) for r in rows], chunksize=8))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "watch.json").write_text(json.dumps(done, indent=1), encoding="utf-8")
    read = [r for r in done if "priority" in r]
    print(f"{len(read)} packages read")
    for level in ("P0", "P1"):
        for r in read:
            if r["priority"] == level:
                rules = ", ".join(sorted({f[0] for f in r["findings"]}))
                print(f"{level}  {r['ecosystem']:5} {ascii(r['name'])[1:-1]}@{r['version']}  {rules}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch the newest packages, then scan them.")
    sub = parser.add_subparsers(dest="step", required=True)
    f = sub.add_parser("fetch", help="download only (needs the network)")
    f.add_argument("--out", type=Path, required=True)
    f.add_argument("--limit", type=int, default=2000, help="packages per registry")
    f.add_argument("--max-mb", type=float, default=0.5, help="skip larger packages; malware is usually small")
    f.add_argument("--npm-window", type=int, default=150_000, help="how many npm changes to look back")
    f.add_argument("--pypi-window", type=int, default=80_000, help="how many PyPI events to look back")
    s = sub.add_parser("scan", help="scan only (needs no network)")
    s.add_argument("--samples", type=Path, required=True)
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    {"fetch": fetch, "scan": scan}[args.step](args)


if __name__ == "__main__":
    sys.exit(main())
