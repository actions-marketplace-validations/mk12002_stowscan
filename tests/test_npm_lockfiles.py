"""npm alternate lockfile formats: yarn.lock, pnpm-lock.yaml, and v1
package-lock. These exercise parser paths the main fixtures don't."""

from __future__ import annotations

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan


def _scan(tmp_path):
    return scan(tmp_path, load_corpus(), generated_at="FIXED")


def test_yarn_lock_registry_anomaly(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"y","dependencies":{"express":"^4.0.0"}}', encoding="utf-8"
    )
    (tmp_path / "yarn.lock").write_text(
        'express@^4.0.0:\n'
        '  version "4.18.2"\n'
        '  resolved "http://198.51.100.9/express.tgz"\n'
        '  integrity sha1-deadbeef\n',
        encoding="utf-8",
    )
    r = _scan(tmp_path)
    fired = {f.rule_id for f in r.findings}
    assert "R4-REGISTRY" in fired  # http + IP-literal host
    assert "R4-HASH" in fired  # sha1 downgrade


def test_pnpm_lock_is_fully_parsed(tmp_path):
    (tmp_path / "package.json").write_text('{"name":"p"}', encoding="utf-8")
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '6.0'\n"
        "packages:\n"
        "  /express@4.18.2:\n"
        "    resolution: {integrity: sha512-x}\n",
        encoding="utf-8",
    )
    r = _scan(tmp_path)
    assert r.warnings == [] and r.stats["locked"] == 1


def test_package_lock_v1_dependencies(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"v1","dependencies":{"lodash":"^4.0.0"}}', encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        '{"name":"v1","lockfileVersion":1,"dependencies":{'
        '"lodash":{"version":"4.17.21","resolved":'
        '"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",'
        '"integrity":"sha512-good"}}}',
        encoding="utf-8",
    )
    r = _scan(tmp_path)
    # A clean v1 lock of a known package should produce no drift/registry noise.
    assert not any(f.rule_id.startswith("R4") for f in r.findings)
