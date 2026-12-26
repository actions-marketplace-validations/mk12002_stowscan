#!/usr/bin/env python3
"""Can `stowscan compare` tell a hijacked update from an ordinary one?

    PYTHONPATH=src python benchmarks/run_updates.py --split fresh --out updates.csv

- hijacked: the `compromised_lib` part of the Datadog dataset, at the commit pinned below,
  against the last clean release that is still on the registry;
- ordinary: two neighboring releases of popular packages.

Rules may be tuned on `--split tune`. `unseen` was for reporting only until its results were used for the age of new
dependencies; since then `fresh` is the one to report. The list of known malware is
switched off, and so is the registry's record of who published a release: registries delete it for
hijacked releases, so it would favor the ordinary ones.

THE SAMPLES ARE LIVE MALWARE. They are read in memory: no part of one is written to disk, except its
package.json, and nothing is run. Needs the network and about an hour.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import random
import re
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from fetch_samples import COMMIT, REPO, fetch

from stowscan import abilities, compare
from stowscan.core.corpus import load_corpus
from stowscan.core.intel import Intel
from stowscan.core.models import Confidence
from stowscan.core.risk import assess

PER_DAY = 5
ORDINARY = {"npm": 170, "pypi": 80}  # each from the 1,000 most popular names, and again from the rest
MAX_BYTES = 25_000_000
RAW = f"https://raw.githubusercontent.com/{REPO}/{COMMIT}/samples/"
CORPUS = load_corpus()

File = tuple[str, int, bytes]


def in_tar(data: bytes) -> Iterator[File]:
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            stream = archive.extractfile(member) if member.isreg() else None
            if stream:
                yield member.name.split("/", 1)[-1], member.size, stream.read(abilities._MAX_CODE)


def in_zip(data: bytes, password: bytes | None = None) -> Iterator[File]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist():
            if not info.is_dir():
                with archive.open(info, pwd=password) as stream:
                    yield info.filename, info.file_size, stream.read(abilities._MAX_CODE)


def profile(ecosystem: str, files: Iterable[File]) -> abilities.Profile:
    files = list(files)
    content = {name: raw for name, _, raw in files}
    manifest = content.get("package.json", b"{}")
    if ecosystem == "npm":
        package, needs = abilities._npm(manifest.decode("utf-8-sig", "replace"))
    else:
        metadata = next((raw for n, raw in content.items() if re.search(r"(^|/)(METADATA|PKG-INFO)$", n)), b"")
        package, needs = abilities._python(metadata.decode("utf-8", "replace").replace("\r\n", "\n"))
    result = abilities.Profile(package, dependencies=needs)
    for name, size, raw in files:
        abilities.read_file(result, name, raw, size)

    def starts(what: str, file: str) -> None:
        if not any(rule == "U-INSTALL" and known.startswith(what.partition(": ")[0]) for rule, known in result.abilities):
            ability = abilities.Ability("U-INSTALL", what, abilities.HIGH, Confidence.MEDIUM, file, 0, "")
            result.add(ability)

    if ecosystem == "npm":
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            target = Path(folder, "node_modules", "p")
            target.mkdir(parents=True)
            (target / "package.json").write_bytes(manifest)
            if "binding.gyp" in content:
                (target / "binding.gyp").write_text("{}")
            Path(folder, "package.json").write_text('{"dependencies": {"p": "1"}}')
            abilities._automatic(Path(folder), result)
        try:  # an antivirus may have kept the file from the disk
            scripts = json.loads(manifest.decode("utf-8-sig", "replace")).get("scripts") or {}
        except ValueError:
            scripts = {}
        for hook in ("preinstall", "install", "postinstall"):
            if isinstance(scripts.get(hook), str) and scripts[hook].strip():
                starts(f"{hook}: {scripts[hook].strip()[:200]}", "package.json")
    else:
        for name, raw in content.items():
            if name == "setup.py":
                starts("setup.py", name)
            elif name.endswith(".pth") and re.search(rb"^\s*import", raw, re.M):
                starts("startup file " + re.sub(r"\d+(\.\d+)*", "*", name.rpartition("/")[2]), name)
    return result


def first_published(ecosystem: str, name: str) -> date | None:
    try:
        if ecosystem == "npm":
            days = [json.loads(fetch("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")))["time"]["created"]]
        else:
            releases = json.loads(fetch(f"https://pypi.org/pypi/{name}/json"))["releases"]
            days = [file["upload_time"] for files in releases.values() for file in files]
        return min(date.fromisoformat(day[:10]) for day in days)
    except (OSError, KeyError, ValueError):
        return None


def judge(old: abilities.Profile, new: abilities.Profile, day: date) -> dict[str, str]:
    """`day` is when the new release came out: the age of its dependencies is counted from there."""
    dependencies = compare._new_dependencies(old, new, CORPUS, Intel(), first_published, day)
    findings = [*compare._new_abilities(old, new), *dependencies]
    if not findings:
        return {"priority": "", "rules": ""}
    return {
        "priority": str(assess(new.package, findings).priority),
        "rules": " ".join(sorted({f"{f.rule_id}:{f.severity}" for f in findings})),
    }


def numbers(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", version)[:3]]


def about(ecosystem: str, name: str) -> dict[str, object]:
    """Release -> where its file is."""
    if ecosystem == "npm":
        data = json.loads(fetch("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")))
        times = data.get("time", {})
        return {v: {**d["dist"], "day": times.get(v, "")[:10]} for v, d in data.get("versions", {}).items() if "-" not in v}
    data = json.loads(fetch(f"https://pypi.org/pypi/{name}/json"))
    return {v: files for v, files in data["releases"].items() if files and re.fullmatch(r"[\d.]+", v)}


def released(ecosystem: str, where: object) -> tuple[abilities.Profile, bool]:
    """(profile, whether it is a wheel)"""
    if ecosystem == "npm":
        assert isinstance(where, dict)
        if where.get("unpackedSize", 0) > MAX_BYTES:
            raise ValueError("too large")
        return profile("npm", in_tar(fetch(where["tarball"]))), False
    assert isinstance(where, list)

    def rank(file: dict[str, str]) -> tuple[int, str]:
        name, is_wheel = file["filename"], file["packagetype"] == "bdist_wheel"
        linux = "x86_64" in name and "linux" in name
        return (0 if name.endswith("none-any.whl") else 1 if is_wheel and linux else 2 if is_wheel else 3), name

    chosen = min(where, key=rank)
    if chosen["size"] > MAX_BYTES:
        raise ValueError("too large")
    zipped = chosen["filename"].endswith((".whl", ".zip"))
    data = fetch(chosen["url"])
    return profile("pypi", in_zip(data) if zipped else in_tar(data)), chosen["filename"].endswith(".whl")


def is_malware(ecosystem: str, name: str, version: str) -> bool:
    """The dataset does not list every infected release, OSV knows more."""
    package = {"name": name, "ecosystem": {"npm": "npm", "pypi": "PyPI"}[ecosystem]}
    body = json.dumps({"package": package, "version": version}).encode()
    request = urllib.request.Request("https://api.osv.dev/v1/query", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return any(v["id"].startswith("MAL-") for v in json.load(response).get("vulns", []))


def hijacked(ecosystem: str, path: str, name: str, bad: set[str]) -> dict[str, str]:
    version = path.split("/")[1]
    releases = about(ecosystem, name)
    earlier = [v for v in releases if v not in bad and numbers(v) < numbers(version)]
    before = next((v for v in sorted(earlier, key=numbers, reverse=True) if not is_malware(ecosystem, name, v)), "")
    if not before:
        raise ValueError("no clean earlier release")
    old, _ = released(ecosystem, releases[before])
    data = fetch(f"{RAW}{ecosystem}/compromised_lib/{urllib.parse.quote(path)}")
    files = list(in_zip(data, b"infected"))
    inner = [f for f in files if f[0].endswith((".tgz", ".whl", ".tar.gz"))]
    if inner and len(files) <= 2:  # else they are files that the package itself carries
        files = list(in_zip(inner[0][2]) if inner[0][0].endswith(".whl") else in_tar(inner[0][2]))
    elif ecosystem == "npm":
        manifests = [n for n, _, _ in files if n.rpartition("/")[2] == "package.json"]
        folder = min(manifests, key=lambda n: (n.count("/"), n)).removesuffix("package.json")
        files = [(n.removeprefix(folder), size, raw) for n, size, raw in files if n.startswith(folder)]
    day = date.fromisoformat(path.split("/")[2][:10])  # when Datadog collected it
    return {"old": before, "new": version, **judge(old, profile(ecosystem, files), day)}


def ordinary(ecosystem: str, name: str, seed: int, bad: set[str]) -> dict[str, str]:
    releases = {v: where for v, where in about(ecosystem, name).items() if v not in bad}
    order = sorted((v for v in releases if re.fullmatch(r"[\d.]+", v)), key=numbers)
    if len(order) < 2:
        raise ValueError("one release")
    at = random.Random(seed).randrange(max(1, len(order) - 12), len(order))
    (old, a), (new, b) = (released(ecosystem, releases[v]) for v in (order[at - 1], order[at]))
    if a != b:
        raise ValueError("a wheel against a source archive")
    where = releases[order[at]]
    day = where["day"] if ecosystem == "npm" else min(f["upload_time"] for f in where)[:10]  # type: ignore[index,call-overload]
    return {"old": order[at - 1], "new": order[at], **judge(old, new, date.fromisoformat(day))}


def work(job: tuple) -> dict[str, str]:
    kind, ecosystem, name, detail, bad = job
    row = {"group": f"{ecosystem}/{kind}", "name": name}
    try:
        if kind == "hijacked":
            return {**row, **hijacked(ecosystem, detail, name, bad)}
        return {**row, **ordinary(ecosystem, name, detail, bad)}
    except Exception as exc:  # one broken package must not end the run
        return {**row, "not_compared": f"{type(exc).__name__}: {exc}"[:100]}


def jobs(split: str) -> list[tuple]:
    out: list[tuple] = []
    listed = json.loads(fetch(f"https://api.github.com/repos/{REPO}/git/trees/{COMMIT}"))["tree"]
    samples = json.loads(fetch(next(e["url"] for e in listed if e["path"] == "samples")))["tree"]
    chosen = random.Random(7)
    bad: dict[str, dict[str, set[str]]] = {}
    for ecosystem in ("npm", "pypi"):
        tree = json.loads(fetch(next(e["url"] for e in samples if e["path"] == ecosystem)))["tree"]
        libraries = next(e["url"] for e in tree if e["path"] == "compromised_lib")
        entries = [e for e in json.loads(fetch(libraries + "?recursive=1"))["tree"] if e["path"].endswith(".zip")]

        def named(path: str) -> str:  # '@scope@name/1.0/...' -> '@scope/name'
            folder = path.split("/")[0]
            return folder[0] + folder[1:].replace("@", "/", 1)

        versions = bad.setdefault(ecosystem, {})
        days: dict[str, dict[str, str]] = {}
        for entry in sorted(entries, key=lambda e: e["path"]):
            path = entry["path"]
            versions.setdefault(named(path), set()).add(path.split("/")[1])
            if entry["size"] < MAX_BYTES:
                days.setdefault(path.split("/")[2][:10], {}).setdefault(named(path), path)
        for day in sorted(days):
            names = sorted(days[day], key=lambda n: days[day][n])
            chosen.shuffle(names)
            start = {"tune": 0, "unseen": 1, "fresh": 2}[split] * PER_DAY
            part = names[start:] if split == "fresh" else names[start : start + PER_DAY]
            if split == "fresh":
                part = part[: 2 * PER_DAY]
            out += [("hijacked", ecosystem, n, days[day][n], versions[n]) for n in part]
    picks = random.Random(3)
    first: set[tuple[str, str]] = set()
    for turn in ("tune", "unseen", "fresh"):
        for ecosystem, count in ORDINARY.items():
            names = [n for n in CORPUS._ordered[ecosystem] if (ecosystem, n) not in first]
            sample = picks.sample(names[:1000], count) + picks.sample(names[1000:], count)
            if turn != "fresh":
                first |= {(ecosystem, n) for n in sample}
            if turn == split:
                known = bad[ecosystem]
                out += [("ordinary", ecosystem, n, k, known.get(n, set())) for k, n in enumerate(sample)]
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--split", choices=("tune", "unseen", "fresh"), default="fresh")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--limit", type=int, default=None, help="only the first N, to try the script")
    args = parser.parse_args()
    todo = jobs(args.split)
    if args.limit:
        todo = todo[: args.limit] + todo[-args.limit :]
    counts: dict[str, Counter[str]] = {}
    with ProcessPoolExecutor(args.workers) as pool, args.out.open("w", encoding="utf-8", newline="\n") as file:
        columns = ["group", "name", "old", "new", "priority", "rules", "not_compared"]
        writer = csv.DictWriter(file, columns, restval="", lineterminator="\n")
        writer.writeheader()
        for row in pool.map(work, todo):
            writer.writerow(row)
            file.flush()
            result = "not compared" if "not_compared" in row else row["priority"] or "nothing"
            counts.setdefault(row["group"], Counter())[result] += 1
    for group, counter in counts.items():
        print(group, dict(sorted(counter.items())))


if __name__ == "__main__":
    main()
