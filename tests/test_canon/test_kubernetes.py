"""Kubernetes manifest canonicalizer verification against spec v1.0.

Normative spec: gossamer-suite/specs/kubernetes-canonical-form.md.
"""

from __future__ import annotations

import pytest

from basemark.canon import kubernetes as k8s
from basemark.canon import CanonError

# --- Spec reference example --------------------------------------------------

SPEC_INPUT = """apiVersion: v1
kind: Pod
metadata:
  name: web
  creationTimestamp: "2026-01-01T00:00:00Z"
  labels: {app: web}
spec:
  containers:
    - name: web
      image: nginx:1.27
      ports: [{containerPort: 80}]
status:
  phase: Running
"""

SPEC_CANONICAL = (
    '{"apiVersion":"v1","kind":"Pod","metadata":{"labels":{"app":"web"},"name":"web"},'
    '"spec":{"containers":[{"image":"nginx:1.27","name":"web","ports":[{"containerPort":80}]}]}}'
)


def test_spec_reference_example():
    assert k8s.canonicalize(SPEC_INPUT).decode("utf-8") == SPEC_CANONICAL


# --- Multi-document: order preserved, empty docs dropped ----------------------

def test_multi_document_order_preserved():
    text = "apiVersion: v1\nkind: A\n---\napiVersion: v1\nkind: B\n"
    out = k8s.canonicalize(text).decode("utf-8")
    assert out.index("A") < out.index("B")


def test_empty_documents_dropped():
    text = "---\n---\napiVersion: v1\nkind: A\n---\n---\n"
    assert k8s.canonicalize(text).decode("utf-8") == \
        '{"apiVersion":"v1","kind":"A"}'


def test_trailing_separator_adds_nothing():
    text = "apiVersion: v1\nkind: A\n---\n"
    assert k8s.canonicalize(text).decode("utf-8") == \
        '{"apiVersion":"v1","kind":"A"}'


# --- Rejections: duplicate keys, non-string keys -----------------------------

def test_duplicate_key_rejected():
    with pytest.raises(CanonError):
        k8s.canonicalize("apiVersion: v1\napiVersion: v2\n")


def test_non_string_key_rejected():
    with pytest.raises(CanonError):
        k8s.canonicalize("1: value\n")


# --- Server-injected metadata and status stripped ----------------------------

def test_metadata_fields_stripped():
    text = """apiVersion: v1
kind: Pod
metadata:
  name: web
  creationTimestamp: "2026-01-01T00:00:00Z"
  resourceVersion: "123"
  uid: "abc"
  generation: 2
  managedFields: [{field: x}]
  selfLink: /api/v1/pods/web
  labels: {app: web}
"""
    assert '"creationTimestamp"' not in k8s.canonicalize(text).decode("utf-8")
    assert '"resourceVersion"' not in k8s.canonicalize(text).decode("utf-8")
    assert '"generation"' not in k8s.canonicalize(text).decode("utf-8")
    assert '"managedFields"' not in k8s.canonicalize(text).decode("utf-8")
    assert '"labels"' in k8s.canonicalize(text).decode("utf-8")


def test_top_level_status_stripped():
    text = "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nstatus: {phase: Running}\n"
    assert "phase" not in k8s.canonicalize(text).decode("utf-8")


def test_nested_metadata_stripped_in_list():
    text = """apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata: {name: web, creationTimestamp: "x"}
"""
    out = k8s.canonicalize(text).decode("utf-8")
    assert "creationTimestamp" not in out
    assert '"name":"web"' in out


# --- Array order preserved (spec §3) ------------------------------------------

def test_array_order_preserved():
    text = """apiVersion: v1
kind: Pod
spec:
  containers:
    - name: b
    - name: a
"""
    out = k8s.canonicalize(text).decode("utf-8")
    assert out.index('{"name":"b"}') < out.index('{"name":"a"}')


# --- Scalars (spec §5) --------------------------------------------------------

def test_numbers_normalized_and_quantities_preserved():
    text = """apiVersion: v1
kind: Pod
spec:
  replicas: 1
  other: 1.0
  resources:
    limits: {cpu: "100m"}
"""
    out = k8s.canonicalize(text).decode("utf-8")
    assert '"replicas":1' in out
    assert '"other":1' in out
    assert '"cpu":"100m"' in out


def test_yaml_booleans_resolved():
    text = "apiVersion: v1\nkind: Pod\nspec:\n  x: yes\n  y: on\n  z: true\n"
    out = k8s.canonicalize(text).decode("utf-8")
    assert '"x":true' in out and '"y":true' in out and '"z":true' in out


def test_timestamps_stay_strings():
    # Disabled the YAML timestamp resolver: dates serialize as strings.
    text = 'apiVersion: v1\nkind: Pod\nmetadata:\n  annotations:\n    when: 2026-01-01\n'
    out = k8s.canonicalize(text).decode("utf-8")
    assert '"when":"2026-01-01"' in out


# --- Anchors and aliases resolved --------------------------------------------

def test_anchors_aliases_resolved():
    text = """apiVersion: v1
kind: Pod
spec:
  a: &ref {x: 1}
  b: *ref
"""
    out = k8s.canonicalize(text).decode("utf-8")
    assert '"a":{"x":1}' in out and '"b":{"x":1}' in out


# --- detect() ----------------------------------------------------------------

def test_detect_yaml_manifest():
    assert k8s.detect("apiVersion: v1\nkind: Pod\n")


def test_detect_json_manifest():
    assert k8s.detect('{"apiVersion": "v1", "kind": "Pod"}')


def test_detect_false_for_plain_yaml():
    assert not k8s.detect("name: hello\nvalue: 1\n")


def test_detect_false_for_nginx():
    assert not k8s.detect("server {\n  listen 80;\n}\n")
