"""Kubernetes manifest canonical form v1.0 (spec: kubernetes-canonical-form.md).

Deterministic canonical form for Kubernetes YAML/JSON manifests so that a
manifest that only changed formatting, key order, or server-injected metadata
hashes identically, while any spec change changes the hash.

Parsing uses PyYAML (the same dependency pipewatch already carries) with a
custom SafeLoader subclass that rejects duplicate mapping keys and non-string
keys -- both of which PyYAML's safe_load otherwise silently accepts (last-wins
and arbitrary hashable keys respectively). The timestamp implicit resolver is
disabled so ISO dates stay strings (spec section 5), matching Kubernetes's own
YABM-to-JSON behaviour. The value is then serialized with the IAM spec's string
and number rules (basemark.canon.iamjson.serialize), which already sorts object keys
by Unicode code point and normalizes numbers per RFC 8785.

Security: this module never calls yaml.load (arbitrary-code-exec risk); only
the SafeLoader subclass is used. Input is untrusted and bounded by the caller's
size limits. Deeply nested input raises CanonError instead of leaking a
RecursionError.
"""

from __future__ import annotations

import re

import yaml
from yaml.nodes import MappingNode
from yaml.resolver import BaseResolver

from basemark.canon import CanonError, sha256_hex
from basemark.canon import iamjson

SPEC_VERSION = "1.0"

# Server-injected metadata (spec section 4): assigned by the API server, not
# the author. Stripped wherever they appear in a `metadata` object.
_META_STRIP = frozenset({
    "creationTimestamp", "resourceVersion", "uid",
    "generation", "managedFields", "selfLink",
})

_TIMESTAMP_TAG = "tag:yaml.org,2002:timestamp"


# ---------------------------------------------------------------------------
# Strict loader: reject duplicate keys and non-string keys, keep dates strings
# ---------------------------------------------------------------------------

class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that fails closed on ambiguous or non-Kubernetes YAML."""


def _construct_mapping(loader, node, deep=False):
    if not isinstance(node, MappingNode):
        raise CanonError("expected a mapping at this position")
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise CanonError(f"non-string mapping key: {key!r}")
        if key in mapping:
            raise CanonError(f"duplicate mapping key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


# A fresh implicit-resolver table with the timestamp resolver removed: dates
# must serialize as strings (spec section 5), never as datetime objects that
# would break JSON serialization. Everything else (YAML 1.1 bools yes/on/off,
# int/float, null) is kept, matching Kubernetes's YAML 1.1 semantics.
_StrictLoader.yaml_implicit_resolvers = {
    ch: [(tag, regexp) for (tag, regexp) in resolvers if tag != _TIMESTAMP_TAG]
    for ch, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_StrictLoader.add_constructor(
    BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


def _strip_metadata_recursive(value):
    """Strip the six server-injected fields from every `metadata` object at
    any depth (spec section 4: "wherever they appear in metadata"). A
    `kind: List`'s items each carry their own metadata with server fields, so
    a top-level-only strip would leave them in and produce constant drift."""
    if isinstance(value, dict):
        meta = value.get("metadata")
        if isinstance(meta, dict):
            for key in _META_STRIP:
                meta.pop(key, None)
        for child in value.values():
            _strip_metadata_recursive(child)
    elif isinstance(value, list):
        for child in value:
            _strip_metadata_recursive(child)


def _strip_document(value):
    """Strip server-injected content from one parsed document.

    Recursive metadata strip (six fields), plus the whole top-level `status`
    object (spec section 4: server-reported state, top-level only).
    """
    _strip_metadata_recursive(value)
    if isinstance(value, dict):
        value.pop("status", None)
    return value


# ---------------------------------------------------------------------------
# Detection (content-aware)
# ---------------------------------------------------------------------------

_YAML_API_VERSION = re.compile(r"(?m)^apiVersion\s*:")
_YAML_KIND = re.compile(r"(?m)^kind\s*:")


def detect(text: str) -> bool:
    """True when text looks like a Kubernetes manifest.

    Requires both apiVersion and kind -- the load-bearing pair every manifest
    carries. YAML keys must be top-level (line start, no indent); JSON form is
    recognized by its quoted keys. Conservative: a false negative only means
    the file is skipped or assigned elsewhere, never a wrong hash.
    """
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return '"apiVersion"' in text and '"kind"' in text
    return bool(_YAML_API_VERSION.search(text) and _YAML_KIND.search(text))


# ---------------------------------------------------------------------------
# Parsing and canonicalization
# ---------------------------------------------------------------------------

def _parse_documents(text):
    """Yield parsed documents, dropping empty (None) documents."""
    try:
        for doc in yaml.load_all(text, Loader=_StrictLoader):
            yield doc
    except yaml.YAMLError as exc:
        # PyYAML errors are terse; wrap with a stable basemark message.
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        problem = getattr(exc, "problem", None) or str(exc)
        raise CanonError(f"invalid YAML: {problem}", line=line) from exc
    except RecursionError as exc:
        raise CanonError("nesting too deep") from exc


def canonicalize(text: str) -> bytes:
    """Canonical UTF-8 bytes of a Kubernetes manifest (spec Algorithm).

    Parses every document (rejecting duplicate/non-string keys), drops empty
    documents, strips server-injected fields, sorts keys by code point via the
    IAM serializer, and joins documents with `\\n---\\n` (no trailing newline).
    """
    docs = [_strip_document(d) for d in _parse_documents(text) if d is not None]
    if not docs:
        return b""
    parts = [iamjson.serialize(d) for d in docs]
    return "\n---\n".join(parts).encode("utf-8")


def canonical_hash(text: str) -> str:
    """SHA-256 hex digest of the canonical form (spec Algorithm step 6)."""
    return sha256_hex(canonicalize(text))


def hash_with_strip(text: str, strip_fields) -> str:
    """Hash with additional `--strip-field` dotted paths removed per document.

    Only meaningful for the JSON-object semantics here; the CLI passes
    strip_fields for kubernetes (and iamjson) files. Text formats ignore it.
    """
    docs = [_strip_document(d) for d in _parse_documents(text) if d is not None]
    for dotted in strip_fields:
        for doc in docs:
            from basemark.canon import strip_field
            strip_field(doc, dotted)
    if not docs:
        return sha256_hex(b"")
    return sha256_hex(
        "\n---\n".join(iamjson.serialize(d) for d in docs).encode("utf-8")
    )
