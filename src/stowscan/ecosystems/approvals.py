"""Which dependencies a project lets run install scripts.

npm 12, pnpm 10 and Bun run a dependency's install script only if the project
says so. That list is a security decision, and one added line is easy to miss in
a pull request, so a scan shows it and `stowscan diff` reports additions.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from stowscan.core.models import ScriptApproval


def _split(spec: str) -> tuple[str, str]:
    """'esbuild@1.0.0 || 1.0.1' -> name and versions. '' means any version."""
    if "://" in spec or spec.startswith(("file:", "github:", "git@")):
        return spec, ""
    name, _, version = spec[1:].partition("@")
    return spec[:1] + name, "" if version.strip() == "*" else version.strip()


def _approvals(specs: Iterable[str], text: str, path: str) -> Iterator[ScriptApproval]:
    for spec in specs:
        spec = spec.strip()
        if spec and spec != "*":  # npm has no wildcard and ignores this one
            position = text.find(spec)
            line = text.count("\n", 0, position) + 1 if position >= 0 else 0
            name, version = _split(spec)
            yield ScriptApproval(name, version, path, line)


def _switched_on(table: object) -> list[str]:
    """Keys set to true, without those a bare 'name: false' overrules."""
    if not isinstance(table, dict):
        return []
    denied = {_split(str(k))[0] for k, v in table.items() if v is False and not _split(str(k))[1]}
    return [str(k) for k, v in table.items() if v is True and _split(str(k))[0] not in denied]


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def from_manifest(data: dict, text: str, path: str) -> list[ScriptApproval]:
    pnpm = data.get("pnpm")
    pnpm = pnpm if isinstance(pnpm, dict) else {}
    specs = [
        *_switched_on(data.get("allowScripts")),  # npm
        *_strings(data.get("trustedDependencies")),  # Bun
        *_strings(pnpm.get("onlyBuiltDependencies")),
        *_switched_on(pnpm.get("allowBuilds")),
    ]
    return list(_approvals(specs, text, path))


_NPMRC_RE = re.compile(r"^\s*allow-scripts(?:\[\])?\s*=\s*(.+?)\s*$", re.MULTILINE)
_ITEM_RE = re.compile(r"^\s*-\s*['\"]?([^'\"#\s]+)")
_ENTRY_RE = re.compile(r"^\s+(?:'([^']+)'|\"([^\"]+)\"|([^\s'\":][^:]*)):\s*(true|false)\b")


def from_settings(text: str, path: str) -> list[ScriptApproval]:
    """`.npmrc` and `pnpm-workspace.yaml`."""
    specs: list[str] = []
    if path.endswith(".npmrc"):
        for value in _NPMRC_RE.findall(text):
            specs += value.strip("'\"").split(",")
    elif path.endswith("pnpm-workspace.yaml"):
        section, table = "", {}
        for line in text.splitlines():
            if line[:1].strip() and not line.startswith(("-", "#")):
                section = line.partition(":")[0]
            elif section == "onlyBuiltDependencies" and (item := _ITEM_RE.match(line)):
                specs.append(item.group(1))
            elif section == "allowBuilds" and (entry := _ENTRY_RE.match(line)):
                table[entry.group(1) or entry.group(2) or entry.group(3)] = entry.group(4) == "true"
        specs += _switched_on(table)
    return list(_approvals(specs, text, path))
