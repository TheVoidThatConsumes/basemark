"""IAM JSON canonicalizer verification against the frozen v1.0 reference.

The reference vectors live in tests/fixtures/iamjson-canonical-form.reference.json,
vendored from gossamer-suite/specs/fixtures (the executable definition shared
by the spec, its tests, and the SHA-256 pin). This test file replays every
vector through basemark.canon.iamjson so the vendored canonicalizer cannot drift
from the frozen spec silently.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from basemark.canon import iamjson as iam
from basemark.canon import CanonError

FIXTURE = Path(__file__).parent / "fixtures" / "iamjson-canonical-form.reference.json"


def _load():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _ieee754_to_float(hexstr):
    return struct.unpack(">d", bytes.fromhex(hexstr))[0]


# --- Reference vector: canonical string and SHA-256 pin ---------------------

def test_reference_vector_matches_pinned_sha256():
    v = _load()["vector"]
    assert iam.canonicalize_text(json.dumps(v["input"])) == v["canonical"]
    assert iam.canonical_hash_text(json.dumps(v["input"])) == v["sha256"]


# --- Numeric equivalence (spec section 5) ------------------------------------

def test_numeric_equivalence_pairs():
    for pair in _load()["numeric_equivalence"]["pairs"]:
        for value in pair["values"]:
            assert iam.serialize(value) == pair["canonical"]


def test_rfc8785_number_vectors():
    for row in _load()["rfc8785_numbers"]["vectors"]:
        value = _ieee754_to_float(row["ieee754"])
        assert iam.number_to_json(value) == row["json"]


# --- String serialization (spec section 3) -----------------------------------

def test_unicode_serialization_is_literal():
    u = _load()["unicode_serialization"]
    assert iam.serialize(u["input"]) == u["canonical"]


# --- Key ordering: code point order, not UTF-16 (spec section 1) -------------

def test_key_ordering_code_point_not_utf16():
    k = _load()["key_ordering"]
    assert iam.serialize(dict.fromkeys(k["keys"], 0)) == "{" + ",".join(
        iam._string(key) + ":0" for key in k["code_point_order"]
    ) + "}"


def test_key_ordering_non_bmp_collision():
    n = _load()["key_ordering"]["non_bmp_collision"]
    assert iam.serialize(n["input"]) == n["canonical"]


# --- Strip list: only top-level id (spec "Fields excluded") ------------------

def test_strip_top_level_id_only():
    s = _load()["strip_top_level_id"]
    assert iam.canonicalize_text(json.dumps(s["input"])) == s["canonical"]


# --- Rejected inputs: no canonical form (spec Input assumptions) -------------

def test_rejected_inputs_raise():
    cases = _load()["rejected_inputs"]
    for name, text in cases.items():
        with pytest.raises(CanonError):
            iam.parse(text)


def test_duplicate_key_rejected():
    with pytest.raises(CanonError):
        iam.parse('{"a": 1, "a": 2}')


def test_nan_rejected():
    with pytest.raises(CanonError):
        iam.parse('{"a": NaN}')


def test_lone_surrogate_rejected():
    with pytest.raises(CanonError):
        iam.parse('{"a": "\\ud800"}')


# --- detect(): content-aware sniffing ---------------------------------------

def test_detect_true_for_policy_document():
    assert iam.detect('{"Version": "2012-10-17", "Statement": []}')


def test_detect_true_for_bare_statement_object():
    assert iam.detect('{"Effect": "Allow", "Action": ["s3:GetObject"]}')


def test_detect_false_for_unrelated_json():
    assert not iam.detect('{"name": "hello", "value": 1}')


def test_detect_false_for_non_object():
    assert not iam.detect("[1, 2, 3]")


def test_detect_true_for_policy_shaped_but_unparseable():
    # Looks like a policy but does not parse: still ours to report (fail closed).
    assert iam.detect('{"Statement": [')


# --- Public API surface -------------------------------------------------------

def test_canonical_bytes_and_hash_agree():
    text = '{"Statement":[],"Version":"2012-10-17"}'
    assert iam.canonical_bytes(text) == iam.canonicalize_text(text).encode("utf-8")
    assert iam.canonical_hash_text(text) == iam.canonical_hash(iam.parse(text))


def test_canonical_hash_rejects_raw_text():
    # The value-based canonical_hash must refuse text: hashing a string would
    # serialize it as a JSON string literal, silently producing a wrong hash.
    with pytest.raises(CanonError):
        iam.canonical_hash('{"Statement": []}')
