"""Whether a declared version range can install a given release.

Covers the everyday syntax of npm, PyPI and Cargo, not every corner of it.
Pre-release tags are compared by their numbers only. Anything that does not
parse allows nothing, except the forms that mean "any version".
"""

from __future__ import annotations

import re

_Numbers = tuple[int, ...]
_CLAUSE_RE = re.compile(r"(===|==|~=|!=|>=|<=|>|<|=|\^|~)?\s{0,8}(?<![\w.])v?(\d+(?:\.(?:\d+|[xX*]))*|[xX*])(?:[-+.]?[a-zA-Z][\w.+-]*)?")
_HYPHEN_RE = re.compile(r"(?<!\S)(\S{1,64})\s{1,8}-\s{1,8}(\S{1,64})")
_MAX_LENGTH = 300  # a manifest is untrusted; real ranges are far shorter
_ANY = {"", "*", "x", "latest"}


def _numbers(text: str) -> _Numbers:
    """'1.2.x' -> (1, 2)."""
    out: list[int] = []
    for part in text.split("."):
        if not part.isdigit():
            break
        out.append(int(part))
    return tuple(out)


def _compare(a: _Numbers, b: _Numbers) -> int:
    width = max(len(a), len(b))
    left, right = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return (left > right) - (left < right)


def _clause_allows(operator: str, text: str, version: _Numbers, ecosystem: str) -> bool:
    base = _numbers(text)
    wildcard = base != tuple(int(p) for p in re.findall(r"\d+", text)) or text[-1] in "xX*"
    if not base:
        return True
    if not operator and ecosystem == "cargo" and not wildcard:
        operator = "^"  # a bare Cargo version is a caret range
    order = _compare(version, base)
    if operator in (">", "<", ">=", "<="):
        return {">": order > 0, "<": order < 0, ">=": order >= 0, "<=": order <= 0}[operator]
    if operator == "^":
        nonzero = next((i for i, n in enumerate(base) if n), len(base) - 1)
        return order >= 0 and version[: nonzero + 1] == base[: nonzero + 1]
    if operator == "~":
        return order >= 0 and version[:2] == base[:2]
    if operator == "~=":
        return order >= 0 and version[: len(base) - 1] == base[:-1]
    partial = wildcard or (ecosystem != "pypi" and len(base) < 3)
    same = version[: len(base)] == base if partial else order == 0
    return not same if operator == "!=" else same


def allows(spec: str, version: str, ecosystem: str) -> bool:
    spec, version = spec[:_MAX_LENGTH], version[:_MAX_LENGTH]
    target = _numbers(re.split(r"[-+]", version.lstrip("v="), maxsplit=1)[0])
    for alternative in spec.split("||"):
        text = _HYPHEN_RE.sub(r">=\1 <=\2", alternative.strip())
        if text.lower() in _ANY:
            return True
        clauses = _CLAUSE_RE.findall(text)
        if target and clauses and all(_clause_allows(op, n, target, ecosystem) for op, n in clauses):
            return True
    return False
