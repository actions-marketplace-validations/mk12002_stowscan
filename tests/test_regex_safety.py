"""Every regex runs on untrusted files, so none may slow down on hostile text."""

from __future__ import annotations

import importlib
import pkgutil
import re
import time

import pytest

import stowaway

# Text that makes a careless pattern restart again and again.
UNITS = [
    "a", " ", "'a' ", "curl a", "env |", "./", "${{", "${{ a", "ref:", "run:", "{", "(", "exec(",
    "eval( ", "require(", "import ", "from '", "npx -y ", "1 , ", "child_process ", "/proc/1", "\\",
    "http://", "git+", "'" + "A" * 41 + "' ", "0" * 41, "a-",
]  # fmt: skip


def _patterns() -> dict[str, re.Pattern[str]]:
    found: dict[str, re.Pattern[str]] = {}

    def collect(value: object) -> None:
        if isinstance(value, re.Pattern):
            found[value.pattern] = value
        elif isinstance(value, (list, tuple)):
            for item in value:
                collect(item)
        elif hasattr(value, "regex"):
            collect(value.regex)

    for module in pkgutil.walk_packages(stowaway.__path__, "stowaway."):
        if not module.name.endswith("__main__"):
            for value in vars(importlib.import_module(module.name)).values():
                collect(value)
    return found


@pytest.mark.parametrize("unit", UNITS)
def test_no_pattern_blows_up(unit):
    patterns = _patterns()
    assert len(patterns) > 60
    for prefix in ("", "'", "x "):
        text = prefix + unit * (40_000 // len(unit))
        for pattern in patterns.values():
            start = time.perf_counter()
            pattern.search(text)
            assert time.perf_counter() - start < 1.0, f"{pattern.pattern[:80]} on {unit!r}"
