"""Baseline record/check logic and .imago document handling."""

from __future__ import annotations

import json

import pytest

from basemark import baseline as bsl
from basemark.canon import SPEC_VERSIONS, CanonError
from basemark.envelope import CATEGORY_DRIFT, CATEGORY_FORMAT, CATEGORY_GAP


def test_hash_text_iamjson_matches_reference_pin():
    import json as _json
    from pathlib import Path
    fix = _json.loads(
        (Path(__file__).parent / "fixtures" / "iamjson-canonical-form.reference.json")
        .read_text()
    )
    v = fix["vector"]
    assert bsl.hash_text(_json.dumps(v["input"]), "iamjson") == v["sha256"]


def test_hash_text_is_formatting_insensitive():
    a = '{"Statement": [], "Version": "x"}'
    b = '{ "Version": "x",  "Statement": [] }'
    assert bsl.hash_text(a, "iamjson") == bsl.hash_text(b, "iamjson")


def test_hash_text_strip_field():
    # Strip a field that the canonicalizer does NOT already strip (top-level
    # `id` is already stripped, so it's a poor choice here).
    base = '{"Version": "x", "Statement": []}'
    text = '{"Version": "x", "Statement": [], "extra": 1}'
    without = bsl.hash_text(text, "iamjson")
    stripped = bsl.hash_text(text, "iamjson", strip_fields=("extra",))
    assert without != stripped
    assert stripped == bsl.hash_text(base, "iamjson")


def test_build_entries_and_gaps(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "policy.json").write_text('{"Statement": [], "Version": "x"}')
    (tmp_path / "broken.json").write_text('{"Statement": [')  # looks like IAM, bad JSON
    (tmp_path / "notes.txt").write_text("hello\n")  # not config

    entries, gaps = bsl.build_entries(["."])
    assert list(entries) == ["policy.json"]
    assert entries["policy.json"]["format"] == "iamjson"
    assert len(gaps) == 1 and gaps[0][0] == "broken.json"


def test_document_round_trip(tmp_path):
    entries = {"a.json": {"format": "iamjson", "sha256": "a" * 64,
                          "format_version": SPEC_VERSIONS["iamjson"]}}
    doc = bsl.document(entries, timestamp="2026-12-26T00:00:00Z")
    path = tmp_path / ".imago"
    bsl.write(path, doc)
    loaded = bsl.load(path)
    assert loaded == entries
    raw = json.loads(path.read_text())
    assert raw["version"] == 1
    assert raw["tool"] == "basemark"


def test_load_rejects_unsupported_version(tmp_path):
    path = tmp_path / ".imago"
    path.write_text(json.dumps({"version": 99, "tool": "basemark", "entries": {}}))
    with pytest.raises(bsl.BaselineError):
        bsl.load(path)


def test_load_rejects_wrong_tool(tmp_path):
    path = tmp_path / ".imago"
    path.write_text(json.dumps({"version": 1, "tool": "pipewatch", "entries": {}}))
    with pytest.raises(bsl.BaselineError):
        bsl.load(path)


def test_load_rejects_malformed_sha256(tmp_path):
    path = tmp_path / ".imago"
    path.write_text(json.dumps({
        "version": 1, "tool": "basemark",
        "entries": {"a.json": {"format": "iamjson", "sha256": "not-hex"}},
    }))
    with pytest.raises(bsl.BaselineError):
        bsl.load(path)


def test_load_rejects_unknown_format(tmp_path):
    path = tmp_path / ".imago"
    path.write_text(json.dumps({
        "version": 1, "tool": "basemark",
        "entries": {"a": {"format": "toml", "sha256": "a" * 64}},
    }))
    with pytest.raises(bsl.BaselineError):
        bsl.load(path)


def test_load_rejects_spec_version_drift(tmp_path):
    path = tmp_path / ".imago"
    path.write_text(json.dumps({
        "version": 1, "tool": "basemark",
        "entries": {"a.json": {"format": "iamjson", "sha256": "a" * 64,
                               "format_version": "9.9"}},
    }))
    with pytest.raises(bsl.BaselineError):
        bsl.load(path)


# --- comparison -------------------------------------------------------------

def _entry(fmt, digest, spec="1.0"):
    return {"format": fmt, "sha256": digest, "format_version": spec}


def test_compare_changed():
    recorded = {"a.json": _entry("iamjson", "a" * 64)}
    current = {"a.json": _entry("iamjson", "b" * 64)}
    findings = bsl.compare(recorded, current)
    assert len(findings) == 1
    f = findings[0]
    assert f["subtype"] == "DRIFT" and f["severity"] == "HIGH"
    assert f["category"] == CATEGORY_DRIFT


def test_compare_removed_and_added():
    recorded = {"a.json": _entry("iamjson", "a" * 64)}
    current = {"b.json": _entry("iamjson", "b" * 64)}
    findings = bsl.compare(recorded, current)
    kinds = {f["subtype"]: f["severity"] for f in findings}
    assert len(findings) == 2
    # removed -> MEDIUM, added -> LOW
    assert any(f["severity"] == "MEDIUM" for f in findings)
    assert any(f["severity"] == "LOW" for f in findings)


def test_compare_format_change():
    recorded = {"f": _entry("iamjson", "a" * 64)}
    current = {"f": _entry("nginx", "b" * 64)}
    findings = bsl.compare(recorded, current)
    assert findings[0]["subtype"] == "FMT"
    assert findings[0]["category"] == CATEGORY_FORMAT


def test_compare_clean():
    recorded = {"a.json": _entry("iamjson", "a" * 64)}
    assert bsl.compare(recorded, dict(recorded)) == []


def test_gap_finding_shape():
    f = bsl.gap_finding("x.json", "invalid JSON")
    assert f["category"] == CATEGORY_GAP
    assert f["non_scored"] is True
    assert f["subtype"] == "GAP"


def test_parse_bytes_matches_load(tmp_path):
    entries = {"a.json": {"format": "iamjson", "sha256": "a" * 64,
                          "format_version": SPEC_VERSIONS["iamjson"]}}
    doc = bsl.document(entries)
    bsl.write(tmp_path / ".imago", doc)
    assert bsl.load(tmp_path / ".imago") == bsl.parse_bytes(
        (tmp_path / ".imago").read_bytes(), source=".imago")


def test_parse_bytes_rejects_oversize():
    with pytest.raises(bsl.BaselineError):
        bsl.parse_bytes(b"x" * (bsl.MAX_BASELINE_BYTES + 1))
