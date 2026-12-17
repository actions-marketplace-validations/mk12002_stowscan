#!/usr/bin/env python3
"""Run the real command line on one downloaded malware sample and print its output.

    python benchmarks/show_sample.py --samples /samples/test debug synckit

Use the same container as run_detection.py: no network, and a temporary folder in
memory. The sample is repacked as the .tgz a registry would serve, scanned as a
user would scan it, and deleted. `--ignore-rule R6` leaves out the known-malware
list, so the output shows what the other rules see by themselves.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from stowscan.archive import unpack


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan one malware sample with the real CLI.")
    parser.add_argument("--samples", type=Path, required=True, help="a split folder made by fetch_samples.py")
    parser.add_argument("names", nargs="+", metavar="NAME")
    args = parser.parse_args()
    index = json.loads((args.samples / "index.json").read_text(encoding="utf-8"))["samples"]
    for name in args.names:
        stored = name[0] + name[1:].replace("/", "@")
        sample = next(
            s for s in index if s["name"] in (name, stored) and s["group"].startswith("npm") and "file" in s
        )
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp, "raw")
            raw.mkdir()
            clean = sample["group"].endswith("clean")
            unpack(args.samples / sample["file"], raw, None if clean else b"infected")
            manifest = min(raw.rglob("package.json"), key=lambda p: (len(p.parts), str(p)))
            archive = f"{name.strip('@').replace('/', '-')}-{sample['version']}.tgz"
            with tarfile.open(Path(tmp, archive), "w:gz") as out:
                out.add(manifest.parent, arcname="package")
            command = ["stowscan", archive, "--ignore-rule", "R6", "--fail-on", "P1"]
            print(f"$ {' '.join(command)}", flush=True)
            subprocess.run([sys.executable, "-m", *command], cwd=tmp, stderr=subprocess.STDOUT, check=False)
            print(flush=True)


if __name__ == "__main__":
    main()
