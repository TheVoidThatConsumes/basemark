"""Canonical form modules for basemark's four supported configuration formats.

Each module exposes the same three-function contract:

    detect(text: str) -> bool
        "Is this text my format?" Content-aware sniffing, cheap and
        conservative: a false negative here only means the file is skipped
        (or assigned to another format), never that a wrong canonicalizer
        silently produces a wrong hash.

    canonicalize(text: str) -> bytes
        Deterministic UTF-8 bytes of the canonical form. Two inputs that
        are semantically equivalent produce identical bytes; any semantic
        difference produces different bytes. Formatting-only differences
        produce identical bytes -- that is the whole point of basemark.

    canonical_hash(text: str) -> str
        SHA-256 hex digest of canonicalize(). This is what baselines store.

Canonicalization errors raise CanonError (from canon.__init__) with a
message naming the problem and, where known, the line. A file that cannot
be canonicalized has no hash and becomes a non-scored coverage-gap finding
at the CLI level -- basemark never silently skips it.
"""

from __future__ import annotations

import hashlib


class CanonError(ValueError):
    """Input has no canonical form: unparseable, ambiguous, or out of bounds.

    Callers must treat this as a fail-closed signal (non_scored finding),
    never as "skip this file".
    """

    def __init__(self, message: str, line: int | None = None):
        if line is not None:
            message = f"line {line}: {message}"
        super().__init__(message)
        self.line = line


def sha256_hex(data: bytes) -> str:
    """SHA-256 hex digest of bytes. Every canonicalizer hashes through here
    so the digest spelling (lowercase hex, no prefix) is uniform."""
    return hashlib.sha256(data).hexdigest()


def strip_field(value, dotted: str):
    """Remove a dotted path (dict keys only, descending into lists) from a
    parsed JSON value, in place. Used by `--strip-field` for the JSON-object
    formats (iamjson, kubernetes). Mirrors the reference baseline.py helper.

    Raises CanonError on an empty path segment (e.g. "a..b").
    """
    parts = dotted.split(".")
    if not all(parts):
        raise CanonError(f"invalid field path: {dotted!r}")
    if len(parts) == 1:
        if isinstance(value, dict):
            value.pop(parts[0], None)
        return value
    child = value.get(parts[0]) if isinstance(value, dict) else None
    if isinstance(child, (dict, list)):
        strip_field(child, ".".join(parts[1:]))
    return value


# Format identifiers used across baselines, discovery, and the CLI.
IAMJSON = "iamjson"
DOCKERFILE = "dockerfile"
KUBERNETES = "kubernetes"
NGINX = "nginx"

FORMATS = (IAMJSON, DOCKERFILE, KUBERNETES, NGINX)

# Spec version per format, pinned to the gossamer-suite canonical form
# specs. A baseline records the spec_version each entry was hashed under;
# a check against an entry recorded under a different spec version is a
# hard error (fail closed), because the hash may not mean the same thing.
SPEC_VERSIONS = {
    IAMJSON: "1.0",
    DOCKERFILE: "1.0",
    KUBERNETES: "1.0",
    NGINX: "1.0",
}


def module_for(fmt: str):
    """Return the canonicalizer module for a format name, or None."""
    if fmt == IAMJSON:
        from basemark.canon import iamjson
        return iamjson
    if fmt == DOCKERFILE:
        from basemark.canon import dockerfile
        return dockerfile
    if fmt == KUBERNETES:
        from basemark.canon import kubernetes
        return kubernetes
    if fmt == NGINX:
        from basemark.canon import nginx
        return nginx
    return None
