"""npm 12 script approvals, and results that never say more than was read."""

from __future__ import annotations

import re

import pytest

from stowscan.cli import main
from stowscan.core.corpus import load_corpus
from stowscan.diff import compare
from stowscan.ecosystems.approvals import from_manifest, from_settings
from stowscan.emitters import html_emitter, json_emitter, text_emitter
from tests.helpers import project, rules, scan_files

APP = {"name": "app", "version": "1.0.0", "dependencies": {"esbuild": "0.25.0"}}


@pytest.mark.parametrize(
    "line",
    ["dangerously-allow-all-scripts=true", "dangerously-allow-all-scripts", "min-release-age=0", "min-release-age = 0"],
)
def test_npm12_policy_is_reported(tmp_path, line):
    assert rules(scan_files(tmp_path, {".npmrc": line + "\n"})) == {"R9-POLICY"}


@pytest.mark.parametrize(
    "line",
    ["dangerously-allow-all-scripts=false", "min-release-age=7", "min-release-age=10", "allow-scripts=esbuild", "allow-git=root"],
)
def test_npm12_safe_policy_is_quiet(tmp_path, line):
    assert rules(scan_files(tmp_path, {".npmrc": line + "\n"})) == set()


def _names(approvals):
    return [(a.name, a.version) for a in approvals]


def test_approvals_of_every_package_manager():
    manifest = {
        "allowScripts": {
            "esbuild@0.25.0 || 0.25.1": True, "@scope/a": True, "b@*": True, "*": True,
            "c": False, "c@1.0.0": True, "git+ssh://git@example.com/x.git": True, "d": "yes",
        },
        "trustedDependencies": ["bun-dep", 3],
        "pnpm": {"onlyBuiltDependencies": ["pnpm-dep"], "allowBuilds": {"e": True, "f": False}},
    }  # fmt: skip
    assert _names(from_manifest(manifest, "", "package.json")) == [
        ("esbuild", "0.25.0 || 0.25.1"), ("@scope/a", ""), ("b", ""),
        ("git+ssh://git@example.com/x.git", ""), ("bun-dep", ""), ("pnpm-dep", ""), ("e", ""),
    ]  # fmt: skip
    text = "onlyBuiltDependencies:\n  - esbuild\n  - '@swc/core'  # why\nallowBuilds:\n  sharp: true\n  '@x/y@1.0.0': true\n  z: false\npackages:\n  - 'apps/*'\n"
    assert _names(from_settings(text, "pnpm-workspace.yaml")) == [
        ("esbuild", ""), ("@swc/core", ""), ("sharp", ""), ("@x/y", "1.0.0"),
    ]  # fmt: skip
    assert _names(from_settings("allow-scripts=a, b@1.0.0\n", ".npmrc")) == [("a", ""), ("b", "1.0.0")]


@pytest.mark.parametrize("value", [None, 3, "x", [], {"a": {}}, {"": True}])
def test_odd_approval_values_do_no_harm(value):
    data = {"allowScripts": value, "trustedDependencies": value, "pnpm": value}
    assert from_manifest(data, "", "package.json") == []


def test_a_scan_lists_approvals_without_lowering_the_score(tmp_path):
    r = scan_files(tmp_path, {"package.json": {**APP, "allowScripts": {"esbuild": True}}})
    assert "D-ALLOW" not in rules(r)
    assert any("1 package(s) may run install scripts: esbuild (any version)" in w for w in r.warnings)


def _compare(tmp_path, before, after):
    old = project(tmp_path / "old" / "app", {"package.json": {**APP, "allowScripts": before}})
    new = project(tmp_path / "new" / "app", {"package.json": {**APP, "allowScripts": after}})
    r = compare(old, new, load_corpus(), generated_at="FIXED")
    return [f for f in r.findings if f.rule_id == "D-ALLOW"]


def test_diff_reports_a_new_approval_with_its_line(tmp_path):
    (found,) = _compare(tmp_path, {"a": True}, {"a": True, "esbuild@0.25.0": True})
    assert found.package.name == "esbuild" and found.evidence.line > 1


def test_diff_reports_a_widened_approval_but_not_a_new_pin(tmp_path):
    (found,) = _compare(tmp_path / "1", {"a@1.0.0": True}, {"a": True})
    assert "any version" in found.message
    assert _compare(tmp_path / "2", {"a@1.0.0": True}, {"a@1.0.1": True}) == []
    assert _compare(tmp_path / "3", {"a": True}, {"a@1.0.1": True}) == []
    assert _compare(tmp_path / "4", {"a": True}, {}) == []


def test_unreadable_files_are_not_a_good_score(tmp_path, capsys):
    r = scan_files(tmp_path, {"package.json": '{"name": '})
    assert r.coverage == "none"
    assert "could not be read" in text_emitter.emit(r) and "99/100" not in text_emitter.emit(r)
    assert '"project_score": null' in json_emitter.emit(r)
    assert "could not be read" in html_emitter.emit(r)
    assert main(["scan", str(tmp_path)]) == 0
    assert main(["scan", str(tmp_path), "--require-complete"]) == 1


@pytest.mark.parametrize("path", [".mcp.json", ".claude/settings.json", ".vscode/tasks.json", ".devcontainer/devcontainer.json"])
def test_unreadable_settings_are_a_gap(tmp_path, path):
    r = scan_files(tmp_path, {path: "{oops", "package.json": APP})
    assert r.coverage == "partial" and any(path in g and "did not parse" in g for g in r.gaps)


def test_jsonc_settings_still_parse(tmp_path):
    r = scan_files(tmp_path, {".vscode/tasks.json": '{\n // tasks\n "tasks": [],\n}\n', "package.json": APP})
    assert r.gaps == []


def test_a_mistyped_command_gets_a_suggestion(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["chekc", "npm", "x"]) == 2
    assert "Did you mean 'check'?" in capsys.readouterr().err
    (tmp_path / "chekc").mkdir()
    assert main(["chekc"]) == 0  # a folder of that name wins


# -- the HTML report -----------------------------------------------------------

_BLOCKS = [
    dict(re.findall(r"--([\w-]+):\s*(#\w{6})", block))
    for block in re.findall(r":root \{(.*?)\}", html_emitter._CSS, re.DOTALL)
]
_BADGES = dict(re.findall(r"\.(p\d) \{ background: (#\w{6})", html_emitter._CSS))


def _contrast(a: str, b: str) -> float:
    def luminance(color: str) -> float:
        channels = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("scheme", [0, 1, 2], ids=["light", "dark", "print"])
def test_report_contrast(scheme):
    colors = {**_BLOCKS[0], **_BLOCKS[scheme]}
    texts = ("text", "muted", "critical", "high", "medium", "ok")
    pairs = [(t, b) for t in texts for b in ("bg", "surface", "stripe", "head", "code")]
    pairs += [("band-text", "band"), ("band-muted", "band")]
    low = {p: round(_contrast(colors[p[0]], colors[p[1]]), 2) for p in pairs}
    assert not {p: c for p, c in low.items() if c < 4.5}
    assert len(_BADGES) == 4 and all(_contrast("#ffffff", c) >= 4.5 for c in _BADGES.values())


def test_report_structure(tmp_path):
    html = html_emitter.emit(scan_files(tmp_path, {".npmrc": "strict-ssl=false\n"}))
    assert html.count("<main>") == html.count("</main>") == 1
    assert "<th>" not in html and "<pre>" not in html
    assert html.count("class='tablewrap' tabindex='0' role='region'") == html.count("<table>") == 2
