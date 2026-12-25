"""The browser demo in ``space/`` must match this version and its own examples."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

from stowscan import __version__

SPACE = Path(__file__).resolve().parent.parent / "space"


@pytest.fixture(scope="module")
def demo():
    spec = importlib.util.spec_from_file_location("stowscan_demo", SPACE / "stowscan_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _example(name: str) -> str:
    return (SPACE / name).read_text(encoding="utf-8")


def _scan(demo, text: str, kind: str) -> dict[str, str]:
    return json.loads(demo.scan_text(text, kind))


def test_worker_installs_this_version():
    pinned = re.search(r'STOWSCAN = "([^"]+)"', _example("worker.js"))
    assert pinned and pinned[1] == __version__


def test_page_names_existing_examples():
    names = re.findall(r'data-example="([^"]+)"', _example("index.html"))
    assert len(names) == 2 and all((SPACE / name).is_file() for name in names)


@pytest.mark.parametrize("text", ["", "  \n"])
def test_empty_input_gets_a_message(demo, text):
    assert set(_scan(demo, text, "")) == {"message"}


def test_oversized_input_is_refused(demo):
    assert "2 MB" in _scan(demo, "#" * (demo.MAX_INPUT_BYTES + 1), "")["message"]


def test_risky_example_is_flagged(demo):
    html = _scan(demo, _example("example-risky.json"), "package.json")["html"]
    assert "expresz" in html and "postinstall" in html
    assert "No supply-chain findings" not in html


def test_clean_example_has_no_findings(demo):
    html = _scan(demo, _example("example-clean.json"), "package.json")["html"]
    assert "No supply-chain findings" in html


def test_every_file_type_on_the_page_is_read(demo):
    kinds = re.findall(r'<option value="([^"]+)"', _example("index.html"))
    assert len(kinds) == 15
    for kind in kinds:
        assert "html" in _scan(demo, "x", kind), kind


def test_the_report_needs_no_scripts_and_escapes_input(demo):
    """The page shows it in a sandboxed frame, so it must work without JavaScript."""
    text = '{"name": "a", "dependencies": {"<script>alert(1)</script>": "http://x.invalid/a.tgz"}}'
    assert "<script" not in _scan(demo, text, "package.json")["html"].lower()


def test_a_path_in_the_file_type_cannot_leave_the_folder(demo, tmp_path):
    outside = tmp_path / "package.json"
    _scan(demo, "{}", str(outside))
    assert not outside.exists()
