"""Detection rules. Depend on core + corpus only; consume ScanContext."""

from collections.abc import Callable

from stowscan.core.corpus import Corpus
from stowscan.core.models import Finding, ScanContext
from stowscan.rules import behavior, confusion, lockfile, malware, repo, structure, typosquat

RuleFn = Callable[[ScanContext, Corpus], list[Finding]]

# malware.run is called separately by the engine: it also needs the feeds.
ALL_RULES: list[RuleFn] = [
    typosquat.run,
    confusion.run,
    behavior.run,
    lockfile.run,
    structure.run,
    repo.run,
]


_PARSE_FAILURE = {
    "id": "R0",
    "name": "Malformed manifest",
    "description": "A manifest or lockfile could not be parsed, so it was not fully analyzed. Corruption is occasionally deliberate.",
    "fp_note": "Templates and test data are often invalid on purpose; use --exclude.",
}


def rule_catalog() -> list[dict[str, str]]:
    """Every rule id with description + false-positive note, for `rules list`."""
    from stowscan import compare, diff  # imports the engine, which imports this package

    catalog: list[dict[str, str]] = [_PARSE_FAILURE]
    for mod in (typosquat, confusion, behavior, lockfile, structure, malware, repo, diff, compare):
        catalog.extend(mod.CATALOG)
    return catalog
