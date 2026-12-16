"""Emitter tests: schema validity and byte-determinism across two runs."""

from __future__ import annotations

import json

from stowaway.emitters import html_emitter, json_emitter, sarif_emitter
from tests.conftest import run_scan


def _report():
    return run_scan("npm-project", internal_prefix=("mycorp-",), generated_at="FIXED-TS")


def test_json_is_valid_and_has_fields():
    data = json.loads(json_emitter.emit(_report()))
    assert data["tool"]["name"] == "stowaway"
    assert "project_score" in data
    assert "findings" in data and data["findings"]
    assert data["summary"]["priority_counts"]["P0"] >= 1


def test_json_deterministic_across_runs():
    a = json_emitter.emit(_report())
    b = json_emitter.emit(_report())
    assert a == b


def test_sarif_is_valid_211():
    data = json.loads(sarif_emitter.emit(_report()))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "stowaway"
    assert run["tool"]["driver"]["rules"]  # one descriptor per rule
    assert run["results"]  # one result per finding
    # every result references a valid rule index
    n_rules = len(run["tool"]["driver"]["rules"])
    for res in run["results"]:
        assert res["level"] in ("note", "warning", "error")
        if "ruleIndex" in res:
            assert 0 <= res["ruleIndex"] < n_rules
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        # partialFingerprints enable GitHub code-scanning dedup across runs.
        assert res["partialFingerprints"]["stowawayFingerprint/v1"]


def test_sarif_deterministic_across_runs():
    assert sarif_emitter.emit(_report()) == sarif_emitter.emit(_report())


def test_html_self_contained_no_external_requests():
    html = html_emitter.emit(_report())
    assert html.startswith("<!DOCTYPE html>")
    low = html.lower()
    # No external RESOURCE LOADS (URLs may appear as escaped text inside
    # finding evidence — that is report content, not a network request).
    for needle in ("<script", "<link ", "src=", 'href="http', "@import", "url(http"):
        assert needle not in low, f"external resource load in HTML: {needle}"
    # Confidence surfaced on rows.
    assert "confidence" in low


def test_html_deterministic_across_runs():
    assert html_emitter.emit(_report()) == html_emitter.emit(_report())


def test_html_score_and_formula_present():
    html = html_emitter.emit(_report())
    assert "integrity score" in html.lower()
    assert "formula" in html.lower()


def test_all_formats_agree_on_counts():
    r = _report()
    j = json.loads(json_emitter.emit(r))
    s = json.loads(sarif_emitter.emit(r))
    assert j["summary"]["finding_count"] == len(s["runs"][0]["results"])
    assert j["project_score"] == s["runs"][0]["properties"]["projectScore"]
