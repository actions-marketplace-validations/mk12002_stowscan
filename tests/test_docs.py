"""The documentation must match the code."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

import stowscan
from stowscan.cli import _build_parser
from stowscan.core.config import Config, load_config

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not (ROOT / "docs").is_dir(), reason="docs are not part of this copy")


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_rule_reference_is_current(monkeypatch):
    monkeypatch.setattr(sys, "path", [str(ROOT / "tools"), *sys.path])
    import build_rules_doc

    assert _read("docs/rules.md") == build_rules_doc.render(), "run: python tools/build_rules_doc.py"


def test_every_option_in_the_docs_exists():
    parser = _build_parser()
    commands = next(a for a in parser._actions if hasattr(a, "choices") and a.choices).choices
    real = {o for p in [parser, *commands.values()] for a in p._actions for o in a.option_strings}
    for page in ("README.md", *(f"docs/guide/{p.name}" for p in (ROOT / "docs/guide").glob("*.md"))):
        text = "\n".join(
            line for line in _read(page).splitlines() if not re.match(r"(npm|docker|git|pip|claude) ", line)
        )
        used = set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", text)) - {"--network", "--ignore-scripts", "--no-deps", "--no-binary"}
        if page.endswith("hunting.md"):  # that page runs docker and a script of its own
            continue
        assert used <= real, f"{page}: {used - real}"


def test_every_option_is_documented():
    parser = _build_parser()
    commands = next(a for a in parser._actions if hasattr(a, "choices") and a.choices).choices
    readme = _read("README.md")
    for command in ("scan", "diff"):
        for action in commands[command]._actions:
            for option in action.option_strings:
                if option.startswith("--") and option not in ("--help", "--verbose"):
                    assert option in readme, option


def test_example_config_is_valid_and_settings_are_documented():
    assert load_config(ROOT / "examples" / "stowscan.toml").fail_on == "P1"
    guide = _read("docs/guide/configuration.md")
    for name in Config.__dataclass_fields__:
        assert f"`{name.replace('_', '-')}`" in guide


def test_versions_agree():
    version = stowscan.__version__
    assert f"version: {version}\n" in _read("CITATION.cff")
    assert f"## [{version}]" in _read("CHANGELOG.md")
    assert f"mk12002/stowscan@v{version}" in _read("README.md")
    server = json.loads(_read("server.json"))
    assert {server["version"], server["packages"][0]["version"]} == {version}
    # the MCP registry looks for this line in the README on PyPI
    assert f"<!-- mcp-name: {server['name']} -->" in _read("README.md")


def test_readme_links_work_on_pypi():
    """PyPI shows the README too, and a relative link is broken there."""
    links = re.findall(r"\]\(([^)\s]+)\)", _read("README.md"))
    assert links and all(link.startswith(("https://", "#")) for link in links)
    for link in links:
        ours = re.match(r"https://(?:github\.com/mk12002/stowscan/(?:blob|tree)|raw\.githubusercontent\.com/mk12002/stowscan)/main/([^#]+)", link)
        assert not ours or (ROOT / ours.group(1)).exists(), link


def test_the_old_project_name_is_gone():
    """Only the changelog may mention it, to explain the rename."""
    old = "stow" + "away"
    files = [ROOT / "README.md", ROOT / "pyproject.toml", ROOT / "mkdocs.yml", ROOT / "action.yml"]
    for folder in ("src", "docs", "tests", "tools", "demo", "examples", "action", ".github"):
        files += (f for f in (ROOT / folder).rglob("*") if f.is_file())
    for file in files:
        if file.suffix in {".pyc", ".png", ".gz"}:
            continue
        assert old not in file.read_text(encoding="utf-8", errors="replace").lower(), file
        assert old not in file.name.lower(), file
