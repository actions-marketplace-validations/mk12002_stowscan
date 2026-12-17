"""Report formats, commands and rules on the paths other tests do not reach."""

from __future__ import annotations

import io
import json
import sys

import pytest

from stowscan import mcp_server, update
from stowscan.cli import main
from stowscan.core.baseline import load_baseline
from stowscan.core.corpus import damerau_levenshtein, load_corpus
from stowscan.core.engine import scan, walk_project
from stowscan.core.intel import Intel, parse_datadog_manifest, read_feed, user_data_dir, write_feed
from stowscan.core.models import PackageChange
from stowscan.emitters import (
    html_emitter,
    json_emitter,
    markdown_emitter,
    sarif_emitter,
    text_emitter,
)
from tests.conftest import FIXTURES
from tests.helpers import npm_lock, project, rules, scan_files


@pytest.fixture()
def report():
    return scan(FIXTURES / "npm-project", load_corpus(), generated_at="FIXED")


def _many(report, count=60):
    """A report about many packages, with gaps, warnings and changes."""
    report.gaps = ["bun.lockb is binary"]
    report.warnings = ["careful"]
    report.changes = [
        PackageChange("npm", "added", "", "1.0.0"),
        PackageChange("npm", "gone", "1.0.0", ""),
        *(PackageChange("npm", f"pkg-{i}", "1", "2") for i in range(250)),
    ]
    report.assessments = report.assessments * (count // len(report.assessments) + 1)
    return report


def test_text_report_lists_changes_gaps_and_limits(report):
    text = text_emitter.emit(_many(report), color=True)
    for part in ("+ added 1.0.0", "- gone 1.0.0", "~ pkg-0 1 -> 2", "... and", "not covered: bun.lockb", "note: careful", "\033["):
        assert part in text
    assert "more; use -v" in text
    assert "more; use -v" not in text_emitter.emit(report, verbose=True)


def test_markdown_report_lists_changes_gaps_and_limits(report):
    text = markdown_emitter.emit(_many(report))
    for part in ("<details>", "| `added` | new |", "| removed |", "more packages have findings", "**Not covered**", "**Notes**"):
        assert part in text


def test_clean_reports(tmp_path):
    r = scan_files(tmp_path, {"package.json": {"name": "a"}})
    assert "No findings." in text_emitter.emit(r) and "No findings." in markdown_emitter.emit(r)
    r.changes = []
    assert "No package version was added, removed or changed." in text_emitter.emit(r)
    assert "No new findings." in markdown_emitter.emit(r)


def test_html_shows_gaps_and_warnings(report):
    text = html_emitter.emit(_many(report))
    assert "Not covered by this scan" in text and "bun.lockb is binary" in text and "careful" in text


def test_every_format_is_deterministic():
    first, second = (
        scan(FIXTURES / "pypi-project", load_corpus(), generated_at="FIXED") for _ in range(2)
    )
    for emitter in (text_emitter, json_emitter, html_emitter, sarif_emitter, markdown_emitter):
        assert emitter.emit(first) == emitter.emit(second)


# -- command line ------------------------------------------------------------


def test_stdout_and_quiet(capsys):
    target = str(FIXTURES / "npm-project")
    assert main(["scan", target, "--format", "sarif", "--out", "-"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
    assert main(["scan", target, "--quiet", "--fail-on", "P0"]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_scan_is_the_default_command(tmp_path, monkeypatch, capsys):
    project(tmp_path, {"package.json": {"dependencies": {"expresz": "1"}}})
    assert main([str(tmp_path), "--fail-on", "P1"]) == 1
    monkeypatch.chdir(tmp_path)
    assert main(["--fail-on", "P1"]) == 1
    monkeypatch.setattr(sys, "argv", ["stowscan"])
    assert main() == 0
    assert capsys.readouterr().out.count("expresz") >= 3


def test_every_command_is_known():
    from stowscan import cli

    (commands,) = (a.choices for a in cli._build_parser()._actions if isinstance(a.choices, dict))
    assert set(commands) == cli._COMMANDS


def test_usage_errors(tmp_path, capsys):
    target = str(FIXTURES / "npm-project")
    for args in (
        ["not-a-command"],
        ["scan", str(tmp_path / "missing")],
        ["scan", target, "--ecosystems", "npm,nope"],
        ["scan", target, "--corpus", str(tmp_path / "missing")],
        ["scan", target, "--ignore-rule", "R99"],
        ["scan", target, "--config", str(tmp_path / "missing.toml")],
        ["scan", target, "--write-baseline", str(tmp_path / "no" / "dir.json")],
        ["update", "--ecosystems", "nope"],
    ):
        assert main(args) == 2, args


def test_ignore_rule_takes_a_family_in_any_case(tmp_path, capsys):
    project(tmp_path, {"package.json": {"dependencies": {"expresz": "1"}}})
    assert main(["scan", str(tmp_path), "--ignore-rule", "r1", "--fail-on", "P3"]) == 0
    assert "ignored by rule" in capsys.readouterr().out


def test_baseline_round_trip_returns_when_content_changes(tmp_path, capsys):
    files = {
        "package.json": {"name": "a", "scripts": {"install": "node i.js"}},
        "i.js": "const https = require('https');\n",
    }
    root = project(tmp_path / "p", files)
    baseline = str(tmp_path / "b.json")
    assert main(["scan", str(root), "--write-baseline", baseline]) == 0
    assert main(["scan", str(root), "--baseline", baseline, "--fail-on", "P3"]) == 0
    project(root, {"i.js": "const https = require('https'); go()\n"})
    assert main(["scan", str(root), "--baseline", baseline, "--fail-on", "P3"]) == 1


@pytest.mark.parametrize("text", ["nope", "[]", '{"version": 1}', '{"version": 2, "suppressions": 3}', '{"version": 2, "suppressions": [3, {}]}'])
def test_broken_baseline_suppresses_nothing(tmp_path, text):
    path = project(tmp_path, {"b.json": text}) / "b.json"
    assert load_baseline(path).fingerprints == set()


def test_mcp_command_uses_stdin_and_stdout(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO('\n{"jsonrpc":"2.0","id":1,"method":"ping"}\n'))
    assert main(["mcp"]) == 0
    assert json.loads(capsys.readouterr().out) == {"jsonrpc": "2.0", "id": 1, "result": {}}


def test_mcp_limits_and_internal_errors(monkeypatch):
    def call(name, arguments):
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
        return mcp_server.handle({**request, "params": {"name": name, "arguments": arguments}})

    assert call("check_package", {"ecosystem": "nope", "packages": []})["result"]["isError"]
    assert call("check_package", {"ecosystem": "npm", "packages": ["a"] * 201})["result"]["isError"]

    def broken(*args):
        raise RuntimeError("secret detail")

    monkeypatch.setitem(mcp_server._HANDLERS, "scan_project", broken)
    reply = call("scan_project", {"path": "."})
    assert reply["error"]["code"] == -32603 and "secret" not in json.dumps(reply)


# -- data --------------------------------------------------------------------


def test_data_folder(monkeypatch):
    monkeypatch.delenv("STOWSCAN_DATA_DIR")
    for platform, variable in (("win32", "LOCALAPPDATA"), ("linux", "XDG_DATA_HOME")):
        monkeypatch.setattr(sys, "platform", platform)
        monkeypatch.setenv(variable, "base")
        assert user_data_dir().as_posix() == "base/stowscan"
        monkeypatch.delenv(variable)
        assert user_data_dir().name == "stowscan"


def test_feed_edge_cases(tmp_path, monkeypatch):
    with pytest.raises(ValueError):
        parse_datadog_manifest(b"[]")
    assert parse_datadog_manifest(b'{"a": null, "b": ["1"], "c": [], "d": 3}') == {
        "a": frozenset(),
        "b": frozenset({"1"}),
    }
    write_feed(tmp_path / "f.gz", {"bad\tname": frozenset(), "": frozenset(), "ok": frozenset()}, "t")
    blob = (tmp_path / "f.gz").read_bytes()
    assert read_feed(blob) == {"ok": frozenset()}
    from stowscan.core import intel as module

    monkeypatch.setattr(module, "_MAX_FEED_BYTES", 5)
    with pytest.raises(ValueError):
        read_feed(blob)
    merged = Intel()
    merged.add("npm", {"a": frozenset({"1"}), "b": frozenset({"1"})})
    merged.add("npm", {"a": frozenset({"2"}), "b": frozenset()})
    assert merged.lookup("a", "npm") == {"1", "2"} and merged.lookup("b", "npm") == frozenset()


class _Response(io.BytesIO):
    def __init__(self, body: bytes, url: str = "https://example.invalid/x"):
        super().__init__(body)
        self.geturl = lambda: url


def test_download(tmp_path, monkeypatch):
    seen = {}

    def urlopen(request, timeout):
        seen["agent"] = request.get_header("User-agent")
        return _Response(b"body", seen.get("url", request.full_url))

    monkeypatch.setattr(update.urllib.request, "urlopen", urlopen)
    update._download("https://example.invalid/x", tmp_path / "x")
    assert (tmp_path / "x").read_bytes() == b"body"
    seen["url"] = "http://example.invalid/x"
    with pytest.raises(update.UpdateError, match="insecure"):
        update._download("https://example.invalid/x", tmp_path / "y")
    del seen["url"]
    monkeypatch.setattr(update, "_MAX_DOWNLOAD", 3)
    with pytest.raises(update.UpdateError, match="larger"):
        update._download("https://example.invalid/x", tmp_path / "y")

    def offline(request, timeout):
        raise OSError("no route")

    monkeypatch.setattr(update.urllib.request, "urlopen", offline)
    with pytest.raises(update.UpdateError, match="could not download"):
        update._download("https://example.invalid/x", tmp_path / "y")


def test_update_rejects_damaged_archives_and_skips_unknown(monkeypatch):
    monkeypatch.setattr(update, "_download", lambda url, target: target.write_text("not a zip"))
    with pytest.raises(update.UpdateError, match="damaged"):
        update.update("osv", ("npm",), lambda text: None)
    said: list[str] = []
    assert update.update("datadog", ("cargo",), said.append) == {}
    assert "no data" in said[0]


# -- rules -------------------------------------------------------------------


def test_one_scope_from_two_registries(tmp_path):
    lock = npm_lock(
        {"@zz/a": {}, "@zz/b": {"resolved": "https://npm.example.invalid/@zz/b/-/b-1.0.0.tgz"}}
    )
    r = scan_files(tmp_path, {"package-lock.json": lock})
    assert any("multiple registries" in f.message for f in r.findings)


def test_internal_prefix_locked_to_a_trusted_registry_is_fine(tmp_path):
    lock = npm_lock({"acme-x": {"resolved": "https://npm.acme.example/acme-x/-/acme-x-1.0.0.tgz"}})
    project(tmp_path, {"package.json": {"dependencies": {"acme-x": "1.0.0"}}, "package-lock.json": lock})
    trusted = load_corpus(None, ("ACME-",), ("npm.acme.example",))
    assert "R2" not in rules(scan(tmp_path, trusted, generated_at="FIXED"))
    project(tmp_path, {"package-lock.json": npm_lock({"acme-x": {}})})
    assert "R2" in rules(scan(tmp_path, trusted, generated_at="FIXED"))


def test_version_and_depth_signals(tmp_path):
    packages = {"zz-huge": {"version": "99.9.9"}, "zz-calendar": {"version": "2026.1.1"}, "zz-text": {"version": "next"}}
    lock = npm_lock(packages)
    lock["packages"]["node_modules/" + "/node_modules/".join(f"zz{i}" for i in range(8))] = {"version": "1.0.0"}
    r = scan_files(tmp_path, {"package-lock.json": lock})
    assert {f.package.name for f in r.findings if f.rule_id == "R5-VERSION"} == {"zz-huge"}
    assert "R5-DEPTH" in rules(r)


def test_obfuscated_and_huge_hooks(tmp_path):
    names = ";".join(f"var _0x{i:04x}=1" for i in range(4096, 4130))
    files = {"package.json": {"name": "a", "scripts": {"install": "node i.js"}}}
    r = scan_files(tmp_path / "o", {**files, "i.js": names})
    assert any("obfuscator" in f.message for f in r.findings)
    r = scan_files(tmp_path / "h", {**files, "i.js": "let a = 1;\n" * 60_000})
    assert any("very large" in f.message for f in r.findings)


def test_encoded_programs_are_recognized(tmp_path):
    import base64

    header = base64.b64encode(b"MZ" + b"\0" * 60).decode()
    files = {"package.json": {"name": "a", "scripts": {"install": "node i.js"}}}
    for i, literal in enumerate((header, (b"\x7fELF" + b"\0" * 30).hex())):
        r = scan_files(tmp_path / str(i), {**files, "i.js": f"const b = '{literal}';\n"})
        assert "R3-B5" in rules(r)


def test_transitive_git_dependency_and_plain_http_source(tmp_path):
    lock = npm_lock({"zz-dep": {"resolved": f"git+https://example.invalid/z.git#{'a' * 40}"}})
    assert "R4-SOURCE" in rules(scan_files(tmp_path, {"package-lock.json": lock}))
    files = {"package.json": {"dependencies": {"zz-dep": "http://example.invalid/z.tgz"}}}
    r = scan_files(tmp_path / "h", files)
    assert any("unencrypted" in f.message for f in r.findings)


def test_gitignore_subset(tmp_path):
    files = {
        ".gitignore": "# note\n\n!keep\nskipped/\n*.lock\n" + "x" * 300 + "\n",
        "skipped/package.json": "{}",
        "keep/package.json": "{}",
        "yarn.lock": "",
    }
    root = project(tmp_path, files)
    from stowscan.core.engine import discover

    found = discover(root, respect_gitignore=True)
    assert [f.relative_to(root).as_posix() for f in found.files] == ["keep/package.json"]
    assert len(walk_project(root, [])) == 3


def test_scanning_a_missing_folder_or_unknown_ecosystem(tmp_path):
    r = scan(tmp_path / "missing", load_corpus(), generated_at="FIXED")
    assert r.coverage == "none" and r.warnings
    r = scan(project(tmp_path, {"package.json": "{}"}), load_corpus(), ["npm", "nope"], generated_at="FIXED")
    assert any("unknown ecosystem" in w for w in r.warnings)


def test_edit_distance():
    assert damerau_levenshtein("abc", "abc") == 0
    assert damerau_levenshtein("abc", "acb") == 1
    assert damerau_levenshtein("abc", "abcdefgh") > 2
