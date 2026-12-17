#!/usr/bin/env python3
"""Measure how much real malware a scan catches, and what it says about clean packages.

    python benchmarks/run_detection.py --split test --samples /samples --out results

The samples are live malware, downloaded by fetch_samples.py. Run this in a
throwaway container without a network, as docs/EVIDENCE.md shows. Each sample is
decrypted in memory, written to a temporary folder for the scan, and deleted right
after. Nothing in it is ever run.

Every package is scanned WITHOUT the known-malware list, so a result shows what the
rules find in a package nobody has reported yet.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import tempfile
import time
from collections import Counter
from pathlib import Path

from stowscan.archive import arrange, unpack
from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.core.intel import Intel, load_intel
from stowscan.core.models import InstallScript
from stowscan.rules import behavior

NPM_HOOKS = ("preinstall", "install", "postinstall")


def runs_at_install(eco: str, raw: Path) -> bool:
    if eco == "pypi":
        return any(raw.rglob("setup.py")) or any(raw.rglob("*.pth"))
    manifests = sorted(raw.rglob("package.json"), key=lambda p: (len(p.parts), str(p)))
    if not manifests:
        raise ValueError("no package.json")
    hooks = json.loads(manifests[0].read_text("utf-8-sig", "replace")).get("scripts")
    by_script = isinstance(hooks, dict) and any(h in hooks for h in NPM_HOOKS)
    return by_script or (manifests[0].parent / "binding.gyp").is_file()


def payload(scripts: list[InstallScript]) -> str:
    """Identifies the code that runs at install, whitespace aside. Campaigns put the
    same code into hundreds of packages; this lets each one count once."""
    files = [s.source for s in scripts if s.trigger == "install" and "->" in s.origin]
    code = files or [s.source for s in scripts if s.trigger == "install"]
    return hashlib.sha256("".join("".join(sorted(code)).split()).encode("utf-8", "replace")).hexdigest()[:16]


def examine(job: tuple[dict, Path]) -> dict:
    sample, folder = job
    out = {k: sample[k] for k in ("group", "name", "version")}
    if out["name"].count("@") == 2:  # the dataset stores @scope/name as @scope@name
        out["name"] = "@" + out["name"][1:].replace("@", "/")
    if "error" in sample:
        return {**out, "error": sample["error"]}
    eco, kind = sample["group"].split("/")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            raw, root = Path(tmp, "raw"), Path(tmp, "scan")
            raw.mkdir()
            unpack(folder / sample["file"], raw, None if kind == "clean" else b"infected")
            # The dataset adds registry metadata of its own beside the package.
            for extra in raw.rglob("package_info-*.json"):
                extra.unlink()
            out["runs_at_install"] = runs_at_install(eco, raw)
            arrange(raw, root, npm=eco == "npm")
            SEEN.clear()
            started = time.perf_counter()
            report = scan(root, CORPUS, [eco], "fixed", intel=Intel())
            out["seconds"] = round(time.perf_counter() - started, 3)
            out["payload"] = payload(SEEN)
            counts = report.priority_counts()
            out["priority"] = next((p for p in ("P0", "P1", "P2", "P3") if counts.get(p)), "")
            out["rules"] = sorted({f.rule_id for f in report.findings})
            out["on_known_list"] = INTEL.lookup(out["name"], eco) is not None
    except Exception as exc:  # one broken archive must not end the run
        out["error"] = f"{type(exc).__name__}: {exc}"[:200]
    return out


SEEN: list[InstallScript] = []
_judge = behavior._scan_script


def _watch(script: InstallScript) -> list:
    SEEN.append(script)
    return _judge(script)


behavior._scan_script = _watch
CORPUS, INTEL = load_corpus(), load_intel()


def table(results: list[dict]) -> str:
    lines = [
        "| Group | Packages | P0 | P1 or worse | Any finding | Nothing |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for group in sorted({r["group"] for r in results}):
        rows = [r for r in results if r["group"] == group and "error" not in r]
        hooked = [r for r in rows if r["runs_at_install"]]
        for label, part in ((group, rows), (f"{group}, runs code at install", hooked)):
            if not part:
                continue
            n, c = len(part), Counter(r["priority"] for r in part)
            cells = (c["P0"], c["P0"] + c["P1"], n - c[""], c[""])
            lines.append(
                f"| {label} | {n} | " + " | ".join(f"{x} ({x / n:.1%})" for x in cells) + " |"
            )
    return "\n".join(lines)


def distinct_table(results: list[dict]) -> str:
    """The packages that run code at install, with each distinct payload counted once."""
    lines = ["| Group | Distinct payloads | P1 or worse | Any finding |", "|---|---:|---:|---:|"]
    for group in sorted({r["group"] for r in results}):
        by_payload: dict[str, list[dict]] = {}
        for r in results:
            if r["group"] == group and "error" not in r and r["runs_at_install"]:
                by_payload.setdefault(r["payload"], []).append(r)
        if by_payload:
            n = len(by_payload)
            cells = []
            for wanted in (("P0", "P1"), ("P0", "P1", "P2", "P3")):
                shares = [sum(r["priority"] in wanted for r in rows) / len(rows) for rows in by_payload.values()]
                cells.append(f"{sum(shares):.0f} ({sum(shares) / n:.1%})")
            lines.append(f"| {group} | {n} | {' | '.join(cells)} |")
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--split", choices=("dev", "test"), default="dev")
    p.add_argument("--samples", type=Path, required=True)
    p.add_argument("--workers", type=int, default=10)
    p.add_argument("--out", type=Path, default=Path("detection-results"))
    args = p.parse_args()
    folder = args.samples / args.split
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    jobs = [(s, folder) for s in index["samples"]]
    with concurrent.futures.ProcessPoolExecutor(args.workers) as pool:
        results = list(pool.map(examine, jobs, chunksize=4))
    args.out.mkdir(parents=True, exist_ok=True)
    document = {"commit": index["commit"], "split": args.split, "results": results}
    (args.out / f"detection-{args.split}.json").write_text(
        json.dumps(document, indent=1), encoding="utf-8"
    )
    print(table(results), distinct_table(results), sep="\n\n")
    errors = Counter(r["error"][:60] for r in results if "error" in r)
    print(f"\nnot scanned: {dict(errors) or 'none'}")


if __name__ == "__main__":
    main()
