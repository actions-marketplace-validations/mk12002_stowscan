"""Edge cases: empty/malformed/huge/non-UTF-8/zero-dep/mixed-ecosystem inputs
must degrade gracefully — never crash, never execute anything."""

from __future__ import annotations

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan


def _scan(tmp_path, internal=()):
    return scan(tmp_path, load_corpus(None, internal), generated_at="FIXED")


def test_empty_directory(tmp_path):
    r = _scan(tmp_path)
    assert r.findings == []
    assert r.project_score == 100
    assert r.ecosystems_scanned == []


def test_nonexistent_target(tmp_path):
    r = scan(tmp_path / "does-not-exist", load_corpus(), generated_at="FIXED")
    assert any("not a directory" in w for w in r.warnings)


def test_malformed_json_manifest_is_low_finding(tmp_path):
    (tmp_path / "package.json").write_text("{ not valid json ", encoding="utf-8")
    r = _scan(tmp_path)
    assert any(f.rule_id == "R0" for f in r.findings)
    # must not crash; score reflects only a LOW finding
    assert r.project_score >= 90


def test_malformed_toml_manifest_is_low_finding(tmp_path):
    (tmp_path / "pyproject.toml").write_text("[[[ broken", encoding="utf-8")
    r = _scan(tmp_path)
    assert any(f.rule_id == "R0" for f in r.findings)


def test_utf8_bom_manifest_parses_cleanly(tmp_path):
    # Windows editors often add a UTF-8 BOM; it must not be mistaken for
    # a malformed manifest.
    (tmp_path / "package.json").write_bytes(
        b'\xef\xbb\xbf{"name": "bom-app", "dependencies": {"lodash": "^4.17.21"}}'
    )
    r = _scan(tmp_path)
    assert not any(f.rule_id == "R0" for f in r.findings)
    assert "npm" in r.ecosystems_scanned


def test_non_utf8_manifest_does_not_crash(tmp_path):
    (tmp_path / "package.json").write_bytes(b'{"name": "\xff\xfe bad bytes"}')
    r = _scan(tmp_path)  # must not raise
    assert isinstance(r.findings, list)


def test_zero_dependency_project(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name": "empty-app", "version": "1.0.0"}', encoding="utf-8"
    )
    r = _scan(tmp_path)
    assert r.project_score == 100
    assert "npm" in r.ecosystems_scanned


def test_empty_manifest_file(tmp_path):
    (tmp_path / "package.json").write_text("", encoding="utf-8")
    r = _scan(tmp_path)
    assert any(f.rule_id == "R0" for f in r.findings)


def test_lockfile_without_manifest(tmp_path):
    # A lockfile with a package not in any manifest — should still be scanned,
    # no crash. (Structural/registry rules may fire; drift needs a manifest.)
    (tmp_path / "package-lock.json").write_text(
        '{"name":"x","lockfileVersion":3,"packages":{"node_modules/ghost":'
        '{"name":"ghost","version":"99.0.0","resolved":'
        '"https://registry.npmjs.org/ghost/-/ghost-99.0.0.tgz","integrity":"sha512-x"}}}',
        encoding="utf-8",
    )
    r = _scan(tmp_path)
    assert "npm" in r.ecosystems_scanned
    assert any(f.rule_id == "R5-VERSION" for f in r.findings)


def test_mixed_ecosystem_project(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"m","dependencies":{"expresz":"1.0.0"}}', encoding="utf-8"
    )
    (tmp_path / "requirements.txt").write_text("reqeusts==1.0.0\n", encoding="utf-8")
    r = _scan(tmp_path)
    assert {"npm", "pypi"} <= set(r.ecosystems_scanned)
    ecos = {f.package.ecosystem for f in r.findings if f.rule_id == "R1"}
    assert {"npm", "pypi"} <= ecos


def test_huge_lockfile_is_handled(tmp_path):
    # Not over the cap, but large enough to exercise the parser at scale.
    entries = {}
    for i in range(2000):
        entries[f"node_modules/pkg{i}"] = {
            "name": f"pkg{i}",
            "version": "1.0.0",
            "resolved": f"https://registry.npmjs.org/pkg{i}/-/pkg{i}-1.0.0.tgz",
            "integrity": "sha512-x",
        }
    import json

    (tmp_path / "package.json").write_text('{"name":"big"}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"name": "big", "lockfileVersion": 3, "packages": entries}),
        encoding="utf-8",
    )
    r = _scan(tmp_path)  # must complete without error
    assert "npm" in r.ecosystems_scanned


def test_excluded_directories_are_skipped(tmp_path):
    nm = tmp_path / "node_modules" / "evil"
    nm.mkdir(parents=True)
    (nm / "package.json").write_text(
        '{"name":"evil","dependencies":{"expresz":"1.0.0"}}', encoding="utf-8"
    )
    (tmp_path / "package.json").write_text('{"name":"root"}', encoding="utf-8")
    r = _scan(tmp_path)
    # The typosquat inside node_modules must not be picked up.
    assert not any(f.package.name == "expresz" for f in r.findings)
