"""`stowscan update`: download fresher malicious-package feeds.

This and the optional ai.py are the only modules that use the network; fetch.py downloads
through this one. It is imported only by commands that say they download, sends nothing but
plain GET requests, and no scan ever calls it (tests/test_offline_guarantee.py enforces both).
"""

from __future__ import annotations

import http.client
import json
import tempfile
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from stowscan.core.intel import Feed, parse_datadog_manifest, user_data_dir, write_feed

_DATADOG = (
    "https://raw.githubusercontent.com/DataDog/"
    "malicious-software-packages-dataset/main/samples/{}/manifest.json"
)
_OSV = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
_OSV_NAMES = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "go": "Go"}
_TIMEOUT_SECONDS = 60
_MAX_DOWNLOAD = 1024 * 1024 * 1024
_MAX_RECORD = 8 * 1024 * 1024

SOURCES = ("datadog", "osv")


class UpdateError(RuntimeError):
    """A feed could not be refreshed. The previous copy is left in place."""


def _download(url: str, target: Path, limit: int | None = None) -> None:
    limit = _MAX_DOWNLOAD if limit is None else limit
    if not url.startswith("https://"):
        raise UpdateError(f"refusing to fetch over an insecure connection: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "stowscan"})
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
            if not response.geturl().startswith("https://"):
                raise UpdateError(f"{url} redirects to an insecure connection")
            received = 0
            with target.open("wb") as out:
                while block := response.read(1 << 20):
                    received += len(block)
                    if received > limit:
                        raise UpdateError(f"{url} is larger than expected")
                    out.write(block)
    except (OSError, http.client.HTTPException) as exc:
        raise UpdateError(f"could not download {url}: {exc}") from exc


def parse_osv_record(record: dict[str, Any], ecosystem: str) -> Feed:
    """Package versions one OSV `MAL-` advisory marks as malicious."""
    feed: Feed = {}
    if record.get("withdrawn"):
        return feed
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        name = package.get("name")
        if not name or package.get("ecosystem") != _OSV_NAMES[ecosystem]:
            continue
        events = [e for r in affected.get("ranges") or [] for e in r.get("events") or []]
        open_ended = any(e.get("introduced") == "0" for e in events) and not any(
            "fixed" in e or "last_affected" in e for e in events
        )
        versions = frozenset(str(v) for v in affected.get("versions") or [])
        if open_ended:
            versions = frozenset()
        elif not versions:
            continue  # a bounded range without a version list: cannot match exactly
        if name in feed:
            versions = versions | feed[name] if versions and feed[name] else frozenset()
        feed[name] = versions
    return feed


def _read_osv_archive(path: Path, ecosystem: str) -> Feed:
    feed: Feed = {}
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if not info.filename.startswith("MAL-") or info.file_size > _MAX_RECORD:
                    continue
                for name, versions in parse_osv_record(json.loads(archive.read(info)), ecosystem).items():
                    known = feed.get(name)
                    if known is None:
                        feed[name] = versions
                    else:
                        feed[name] = versions | known if versions and known else frozenset()
    except (zipfile.BadZipFile, ValueError) as exc:
        raise UpdateError(f"the OSV archive for {ecosystem} is damaged: {exc}") from exc
    return feed


def update(
    source: str = "datadog",
    ecosystems: tuple[str, ...] = (),
    log: Callable[[str], None] = print,
) -> dict[str, int]:
    """Refresh feeds. Returns the number of malicious names per ecosystem."""
    supported = ("npm", "pypi") if source == "datadog" else tuple(_OSV_NAMES)
    counts: dict[str, int] = {}
    folder = user_data_dir() / "malware"
    with tempfile.TemporaryDirectory(prefix="stowscan-update-") as tmp:
        for eco in ecosystems or supported:
            if eco not in supported:
                log(f"{eco}: {source} has no data for this ecosystem")
                continue
            download = Path(tmp) / f"{eco}.download"
            if source == "datadog":
                _download(_DATADOG.format(eco), download)
                try:
                    feed = parse_datadog_manifest(download.read_bytes())
                except ValueError as exc:
                    raise UpdateError(f"the {eco} feed is damaged: {exc}") from exc
            else:
                _download(_OSV.format(_OSV_NAMES[eco]), download)
                feed = _read_osv_archive(download, eco)
            if not feed and eco in ("npm", "pypi"):
                raise UpdateError(f"the {eco} feed came back empty; keeping the previous copy")
            write_feed(folder / f"{eco}.{source}.txt.gz", feed, source)
            counts[eco] = len(feed)
            log(f"{eco}: {len(feed)} known-malicious names from {source}")
    return counts
