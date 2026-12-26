"""Finding envelope generation and id assignment."""

from __future__ import annotations

import re

from basemark import envelope as env
from basemark import baseline as bsl

ID_RE = re.compile(r"^BM-[A-Z0-9]+-\d{3,}$")


def test_assign_ids_deterministic_and_unique():
    findings = [
        bsl.gap_finding("b.json", "x"),
        bsl.gap_finding("a.json", "y"),
    ]
    first = env.assign_ids(findings)
    second = env.assign_ids(findings)
    assert [f["id"] for f in first] == [f["id"] for f in second]
    ids = [f["id"] for f in first]
    assert len(ids) == len(set(ids))


def test_assign_ids_pattern():
    findings = env.assign_ids([
        {"subtype": "DRIFT", "severity": "HIGH", "category": "config-drift",
         "title": "t", "location": "x"},
    ])
    assert ID_RE.match(findings[0]["id"])


def test_build_envelope_schema_required_keys():
    findings = [
        {"subtype": "DRIFT", "severity": "HIGH", "category": "config-drift",
         "title": "drift", "location": "a.json"},
    ]
    report = env.build_envelope(findings, repo=".")
    assert report["schema_version"] == "1.0"
    assert report["tool"] == "basemark"
    assert "timestamp" in report and "repo" in report
    assert "findings" in report and "summary" in report
    assert report["summary"]["total"] == 1
    assert report["summary"]["HIGH"] == 1
    assert report["summary"]["non_scored_count"] == 0


def test_build_envelope_summary_counts_non_scored():
    findings = [
        bsl.no_baseline_finding(),
        {"subtype": "DRIFT", "severity": "HIGH", "category": "config-drift",
         "title": "t", "location": "a"},
    ]
    report = env.build_envelope(findings, repo=".")
    assert report["summary"]["non_scored_count"] == 1


def test_build_envelope_sorts_by_severity():
    findings = [
        {"subtype": "DRIFT", "severity": "LOW", "category": "config-drift",
         "title": "low", "location": "z"},
        {"subtype": "DRIFT", "severity": "HIGH", "category": "config-drift",
         "title": "high", "location": "a"},
    ]
    report = env.build_envelope(findings, repo=".")
    assert report["findings"][0]["severity"] == "HIGH"
