"""Known-malicious package names: the one signal here that is not a heuristic.

A feed maps a package name to the versions that were malicious; an empty set
means every version was. A snapshot ships with the package so scans work
offline. `stowscan update` (stowscan/update.py, the only module that uses the
network) writes a fresher copy to the user's data directory, and a scan reads
whichever feeds are on disk. This module only ever reads local files.

Feed format: gzip text, one package per line, `name` or `name<TAB>v1,v2`,
with `# key: value` header lines.
"""

from __future__ import annotations

import gzip
import json
import os
import sys
import zlib
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path

from stowscan.core.corpus import Corpus, normalize_name

Feed = dict[str, frozenset[str]]

# A feed is trusted input, but it is also a compressed file. Bound it.
_MAX_FEED_BYTES = 256 * 1024 * 1024


def user_data_dir() -> Path:
    """Where `stowscan update` stores feeds. Override with STOWSCAN_DATA_DIR."""
    override = os.environ.get("STOWSCAN_DATA_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "stowscan"


def parse_datadog_manifest(raw: bytes) -> Feed:
    """DataDog manifest: {name: null | [versions]}; null = every version."""
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("manifest is not an object")
    feed: Feed = {}
    for name, versions in data.items():
        if versions is None:
            feed[str(name)] = frozenset()
        elif isinstance(versions, list) and versions:
            feed[str(name)] = frozenset(str(v) for v in versions)
    return feed


def write_feed(path: Path, entries: Feed, source: str) -> None:
    lines = [f"# source: {source}"]
    for name in sorted(entries):
        if any(c in name for c in "\t\r\n") or not name:
            continue
        versions = ",".join(sorted(entries[name]))
        lines.append(f"{name}\t{versions}" if versions else name)
    blob = gzip.compress(("\n".join(lines) + "\n").encode("utf-8"), 9, mtime=0)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(".partial")
    partial.write_bytes(blob)
    partial.replace(path)  # never leave a half-written feed behind


def read_feed(blob: bytes) -> Feed:
    decoder = zlib.decompressobj(wbits=31)
    text = decoder.decompress(blob, _MAX_FEED_BYTES)
    if decoder.unconsumed_tail:
        raise ValueError("feed is larger than the size cap")
    feed: Feed = {}
    for line in text.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, versions = line.partition("\t")
        feed[name] = frozenset(v for v in versions.split(",") if v)
    return feed


@dataclass
class Intel:
    """Merged feeds, keyed by ecosystem then normalized name."""

    feeds: dict[str, Feed] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def add(self, ecosystem: str, feed: Feed) -> None:
        target = self.feeds.setdefault(ecosystem, {})
        for raw, versions in feed.items():
            name = normalize_name(raw, ecosystem)
            known = target.get(name)
            # "Every version" (empty) wins over a version list.
            if known is None:
                target[name] = versions
            elif known and versions:
                target[name] = known | versions
            else:
                target[name] = frozenset()

    def size(self, ecosystem: str) -> int:
        return len(self.feeds.get(ecosystem, {}))

    def lookup(self, name: str, ecosystem: str, corpus: Corpus | None = None) -> frozenset[str] | None:
        """Malicious versions of `name`: None if unknown, empty for all."""
        versions = self.feeds.get(ecosystem, {}).get(normalize_name(name, ecosystem))
        if versions is None:
            return None
        if not versions and corpus is not None and corpus.is_known(name, ecosystem):
            # An all-versions entry for a hugely popular name means the name
            # was cleaned up and reclaimed, or the entry is wrong.
            return None
        return versions


@lru_cache(maxsize=1)
def _bundled() -> dict[str, Feed]:
    intel = Intel()
    folder = resources.files("stowscan.data.malware")
    for eco in ("npm", "pypi"):
        resource = folder / f"{eco}.txt.gz"
        if resource.is_file():
            intel.add(eco, read_feed(resource.read_bytes()))
    return intel.feeds


def load_intel() -> Intel:
    """The bundled feeds plus any that `stowscan update` downloaded."""
    intel = Intel({eco: dict(feed) for eco, feed in _bundled().items()})
    folder = user_data_dir() / "malware"
    if folder.is_dir():
        for path in sorted(folder.glob("*.txt.gz")):
            eco = path.name.split(".", 1)[0]
            try:
                intel.add(eco, read_feed(path.read_bytes()))
            except (OSError, ValueError, zlib.error) as exc:
                intel.warnings.append(
                    f"malware feed {path} is unreadable ({exc.__class__.__name__}); "
                    "run `stowscan update` to replace it"
                )
    return intel
