from __future__ import annotations

from pathlib import Path

import pytest

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.core.models import Report

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _no_user_feeds(tmp_path_factory, monkeypatch):
    """Feeds a developer downloaded must not change test results."""
    monkeypatch.setenv("STOWSCAN_DATA_DIR", str(tmp_path_factory.mktemp("data")))


@pytest.fixture()
def fixtures_dir() -> Path:
    return FIXTURES


def run_scan(name: str, internal_prefix: tuple[str, ...] = (), generated_at: str = "FIXED") -> Report:
    corpus = load_corpus(None, internal_prefix)
    return scan(FIXTURES / name, corpus, generated_at=generated_at)


@pytest.fixture()
def scan_fixture():
    return run_scan
