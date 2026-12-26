"""Gossamer finding-envelope generation for basemark.

Converts basemark's internal finding dicts (already in the envelope's finding
shape) into a schema/conformant report. Findings are built by the baseline
and check layers with id/severity/category/title/location and, where present,
description/evidence/non_scored; this module only orders them and computes the
summary the aggregate gate reads.

Finding id pattern (schema): ^[A-Z]{2,3}-[A-Z0-9]+-[0-9]{3,}$ -- basemark's prefix
is BM-, registered in gossamer-suite's registry.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from basemark._version import __version__
from basemark.severity import RANK

SCHEMA_VERSION = "1.0"
TOOL = "basemark"

# Categories basemark emits, keyed from schema/categories.json.
CATEGORY_DRIFT = "config-drift"
CATEGORY_FORMAT = "config-format-change"
CATEGORY_INTEGRITY = "artifact-integrity"
CATEGORY_GAP = "coverage-gap"


def _sort_key(finding):
    return (
        RANK.get(finding.get("severity", "INFO"), 4),
        finding.get("location", ""),
        finding.get("subtype", ""),
    )


def assign_ids(findings):
    """Assign stable `BM-<SUBTYPE>-<nnn>` ids in severity-then-location order.

    Findings carry a `subtype` (DRIFT/FMT/GAP/INT) from the builders; this
    numbers them deterministically so unchanged input yields unchanged ids
    (important for diffing).
    """
    counters: dict[str, int] = {}
    result = []
    for f in sorted(findings, key=_sort_key):
        sub = f.get("subtype", "DRIFT")
        counters[sub] = counters.get(sub, 0) + 1
        out = dict(f)
        out["id"] = f"BM-{sub}-{counters[sub]:03d}"
        result.append(out)
    return result


def build_envelope(findings, repo, baseline_commit=None, warnings=None):
    """Build a finding-envelope.schema.json-conformant report dict."""
    ordered = assign_ids(findings)

    summary = {
        "total": len(ordered),
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0,
    }
    for f in ordered:
        summary[f["severity"]] += 1
    summary["non_scored_count"] = sum(1 for f in ordered if f.get("non_scored"))

    envelope = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL,
        "tool_version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repo": str(Path(repo).resolve()),
        "findings": ordered,
        "summary": summary,
    }
    if baseline_commit:
        envelope["baseline_commit"] = baseline_commit
    if warnings:
        envelope["warnings"] = list(warnings)
    return envelope
