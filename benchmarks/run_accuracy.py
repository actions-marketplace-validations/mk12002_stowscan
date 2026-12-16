#!/usr/bin/env python3
"""Measure how accurate name matching is, on names the scanner was not built from.

    python benchmarks/run_accuracy.py

False positives: benchmarks/data/holdout-<eco>.txt lists popular, legitimate
packages ranked just below the bundled corpus (tools/build_data.py writes them).
The scanner does not know them, so every R1 finding on one is a false alarm.

Detection: the same popular names are mutated the way squatters mutate them.
That measures the matcher, not real-world coverage: most malicious packages are
not typosquats at all, and those need R3 and R6 instead.
"""

from __future__ import annotations

import random
from collections import Counter
from pathlib import Path

from stowaway.core.corpus import KEYBOARD_ADJACENT, TOP_TIER, load_corpus, normalize_name
from stowaway.core.models import PackageRef, ScanContext
from stowaway.rules import typosquat

DATA = Path(__file__).parent / "data"


def findings(names: list[str], eco: str, corpus):
    ctx = ScanContext(ecosystem=eco, root=".")
    ctx.declared = [PackageRef(n, normalize_name(n, eco), eco) for n in names]
    return typosquat.run(ctx, corpus)


def mutations(name: str, rng: random.Random) -> dict[str, str]:
    letters = [i for i, c in enumerate(name) if c.isalpha()]
    i = rng.choice(letters)
    out = {
        "dropped letter": name[:i] + name[i + 1 :],
        "doubled letter": name[: i + 1] + name[i:],
        "neighbouring key": name[:i] + rng.choice(sorted(KEYBOARD_ADJACENT[name[i]])) + name[i + 1 :],
        "added affix": f"{name}-js",
    }
    swaps = [j for j in letters if j + 1 < len(name) and name[j] != name[j + 1]]
    if swaps:
        j = rng.choice(swaps)
        out["swapped letters"] = name[:j] + name[j + 1] + name[j] + name[j + 2 :]
    return out


def main() -> None:
    corpus = load_corpus()
    print("False alarms on popular packages outside the corpus\n")
    print(f"{'ecosystem':10} {'packages':>8} {'HIGH':>7} {'MEDIUM':>7} {'LOW':>7} {'P0/P1 rate':>11}")
    for eco in ("npm", "pypi", "cargo", "go"):
        names = (DATA / f"holdout-{eco}.txt").read_text(encoding="utf-8").split()
        levels = Counter(str(f.confidence) for f in findings(names, eco, corpus))
        rate = 100 * levels["HIGH"] / len(names)
        print(
            f"{eco:10} {len(names):8} {levels['HIGH']:7} {levels['MEDIUM']:7} "
            f"{levels['LOW']:7} {rate:10.2f}%"
        )

    print("\nDetection of mutated top-tier names (5+ letters, seed 1)\n")
    rng = random.Random(1)
    for eco in ("npm", "pypi"):
        caught: Counter[str] = Counter()
        total: Counter[str] = Counter()
        for name in corpus.names(eco)[:TOP_TIER]:
            if len(name) < 5 or name.startswith("@") or not name[0].isalpha():
                continue
            for kind, mutant in mutations(name.lower(), rng).items():
                if not corpus.is_known(mutant, eco):
                    total[kind] += 1
                    caught[kind] += bool(findings([mutant], eco, corpus))
        for kind in sorted(total):
            print(f"{eco:6} {kind:18} {caught[kind]:4}/{total[kind]:<4} {100 * caught[kind] / total[kind]:5.1f}%")


if __name__ == "__main__":
    main()
