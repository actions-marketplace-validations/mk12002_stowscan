"""No-network guarantee: a scan must complete with all socket access disabled.

If any code path tried to touch the network at scan time, socket.socket would
raise and this test would fail.
"""

from __future__ import annotations

import ast
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

import stowscan
from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from tests.conftest import FIXTURES


@pytest.fixture()
def no_network(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network access attempted during scan")

    monkeypatch.setattr(socket, "socket", _blocked)
    # Also block the convenience constructors.
    monkeypatch.setattr(socket, "create_connection", _blocked)
    yield


def test_scan_all_fixtures_offline(no_network):
    corpus = load_corpus()
    for name in ("npm-project", "pypi-project", "go-project", "cargo-project", "clean-project"):
        report = scan(FIXTURES / name, corpus, generated_at="FIXED")
        assert isinstance(report.project_score, int)


_NETWORK_MODULES = {"socket", "ssl", "http", "urllib.request", "ftplib", "smtplib", "asyncio", "requests", "httpx"}


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names |= {node.module} | {f"{node.module}.{alias.name}" for alias in node.names}
    return names


def test_only_update_can_reach_the_network():
    package = Path(stowscan.__file__).parent
    for path in package.rglob("*.py"):
        imported = _imports(path)
        networked = {n for n in imported if n in _NETWORK_MODULES or n.split(".")[0] in _NETWORK_MODULES}
        if path.name == "update.py":
            assert networked, "update.py moved; point this test at the new module"
            continue
        assert not networked, f"{path.name} imports {networked}"
        if path.name != "cli.py":
            assert "stowscan.update" not in imported, f"{path.name} imports the updater"


def test_scan_does_not_load_the_updater():
    code = (
        "import sys; from stowscan.cli import main; "
        f"main(['scan', {str(FIXTURES / 'npm-project')!r}, '--quiet']); "
        "sys.exit('stowscan.update' in sys.modules)"
    )
    env = {**os.environ, "PYTHONPATH": str(Path(stowscan.__file__).parents[1])}
    assert subprocess.run([sys.executable, "-c", code], env=env, check=False).returncode == 0
