"""CLI: exit codes, --fail-on gating, ecosystem filtering, output files."""

from __future__ import annotations

import json
from pathlib import Path

from stowscan.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def test_version(capsys):
    assert main(["version"]) == 0
    assert "stowscan" in capsys.readouterr().out


def test_rules_list(capsys):
    assert main(["rules", "list"]) == 0
    out = capsys.readouterr().out
    assert "R1" in out and "R3-B7" in out
    assert "False positives" in out


def test_scan_writes_all_formats(tmp_path):
    out = tmp_path / "report"
    rc = main(
        ["scan", str(FIXTURES / "npm-project"), "--format", "all", "--out", str(out), "--quiet"]
    )
    assert rc == 0
    assert (out / "stowscan-report.json").is_file()
    assert (out / "stowscan-report.html").is_file()
    assert (out / "stowscan-report.sarif").is_file()


def test_fail_on_p0_trips_on_critical_fixture(tmp_path):
    rc = main(
        [
            "scan",
            str(FIXTURES / "npm-project"),
            "--format",
            "json",
            "--out",
            str(tmp_path),
            "--fail-on",
            "P0",
            "--quiet",
        ]
    )
    assert rc == 1  # the B1+B2 escalation is a P0


def test_fail_on_clean_project_passes(tmp_path):
    rc = main(
        [
            "scan",
            str(FIXTURES / "clean-project"),
            "--format",
            "json",
            "--out",
            str(tmp_path),
            "--fail-on",
            "P0",
            "--quiet",
        ]
    )
    assert rc == 0


def test_ecosystems_filter(tmp_path):
    out = tmp_path / "r"
    main(
        [
            "scan",
            str(FIXTURES / "npm-project"),
            "--ecosystems",
            "pypi",
            "--format",
            "json",
            "--out",
            str(out),
            "--quiet",
        ]
    )
    data = json.loads((out / "stowscan-report.json").read_text(encoding="utf-8"))
    # npm project scanned only for pypi -> nothing detected
    assert "npm" not in data["ecosystems_scanned"]


def test_internal_prefix_enables_confusion(tmp_path):
    out = tmp_path / "r"
    main(
        [
            "scan",
            str(FIXTURES / "npm-project"),
            "--internal-prefix",
            "mycorp-",
            "--format",
            "json",
            "--out",
            str(out),
            "--quiet",
        ]
    )
    data = json.loads((out / "stowscan-report.json").read_text(encoding="utf-8"))
    assert any(
        f["rule_id"] == "R2" and f["package"]["name"] == "mycorp-auth"
        for f in data["findings"]
    )


def test_unknown_ecosystem_is_usage_error(tmp_path):
    rc = main(
        ["scan", str(FIXTURES / "npm-project"), "--ecosystems", "bogus", "--out", str(tmp_path)]
    )
    assert rc == 2


def test_scan_nonexistent_path_is_usage_error(tmp_path):
    rc = main(["scan", str(tmp_path / "nope"), "--out", str(tmp_path)])
    assert rc == 2


def test_write_and_apply_baseline(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package.json").write_text(
        '{"name":"a","dependencies":{"expresz":"1.0.0"}}', encoding="utf-8"
    )
    baseline = tmp_path / "baseline.json"
    # Write a baseline suppressing current findings.
    rc = main(["scan", str(proj), "--write-baseline", str(baseline), "--quiet"])
    assert rc == 0
    assert baseline.is_file()

    # A gate that would trip now passes because the finding is baselined.
    out = tmp_path / "r"
    rc = main(
        [
            "scan",
            str(proj),
            "--baseline",
            str(baseline),
            "--format",
            "json",
            "--out",
            str(out),
            "--fail-on",
            "P1",
            "--quiet",
        ]
    )
    assert rc == 0
    data = json.loads((out / "stowscan-report.json").read_text(encoding="utf-8"))
    assert not any(f["rule_id"] == "R1" for f in data["findings"])


def test_json_findings_have_fingerprints(tmp_path):
    out = tmp_path / "r"
    main(
        ["scan", str(FIXTURES / "npm-project"), "--internal-prefix", "mycorp-",
         "--format", "json", "--out", str(out), "--quiet"]
    )
    data = json.loads((out / "stowscan-report.json").read_text(encoding="utf-8"))
    assert all(len(f["fingerprint"]) == 16 for f in data["findings"])


def test_malformed_manifest_does_not_crash_cli(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package.json").write_text("{ broken", encoding="utf-8")
    out = tmp_path / "r"
    rc = main(["scan", str(proj), "--format", "json", "--out", str(out), "--quiet"])
    assert rc == 0  # LOW finding, not a crash
    data = json.loads((out / "stowscan-report.json").read_text(encoding="utf-8"))
    assert any(f["rule_id"] == "R0" for f in data["findings"])
