"""Build small throwaway projects for tests."""

from __future__ import annotations

import json
from pathlib import Path

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.core.models import Report


def project(root: Path, files: dict[str, object]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content, indent=1)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def scan_files(root: Path, files: dict[str, object], **options) -> Report:
    return scan(project(root, files), load_corpus(), generated_at="FIXED", **options)


def rules(report: Report) -> set[str]:
    return {f.rule_id for f in report.findings}


def npm_lock(packages: dict[str, dict], deps: dict[str, str] | None = None) -> dict:
    """A package-lock.json v3. Keys are package names."""
    entries: dict[str, dict] = {"": {"name": "app", "dependencies": deps or {}}}
    for name, extra in packages.items():
        version = extra.get("version", "1.0.0")
        base = name.rsplit("/", 1)[-1]
        entries[f"node_modules/{name}"] = {
            "version": version,
            "resolved": f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz",
            "integrity": "sha512-AAAA",
            **extra,
        }
    return {"name": "app", "lockfileVersion": 3, "packages": entries}
