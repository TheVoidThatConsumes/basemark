"""Baseline record/check for basemark's four configuration formats.

The baseline is a single JSON document named `.imago` holding the canonical
hash of every recognized configuration file, keyed by relative POSIX path:

    {
      "version": 1,
      "tool": "basemark",
      "timestamp": "2026-12-26T12:00:00Z",
      "format_versions": {"iamjson": "1.0", ...},
      "entries": {
        "iam/policy.json": {"format": "iamjson", "sha256": "<64 hex>",
                            "format_version": "1.0"}
      }
    }

Record hashes every recognized file; check re-hashes and compares. Exit codes
are handled by the CLI (0 clean, 1 findings, 2 usage/input error). Paths are
recorded relative to the current working directory, exactly as the reference
baseline.py does, so the same spellings must be passed to record and check.

Fail-closed: a file a canonicalizer recognizes but cannot parse becomes a
coverage-gap finding (never silently skipped). A baseline recorded under a
different spec version is a hard error.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from basemark.canon import (
    IAMJSON, KUBERNETES, SPEC_VERSIONS, FORMATS, CanonError, module_for,
    sha256_hex, strip_field,
)
from basemark import discover
from basemark import severity as sev
from basemark.envelope import (
    CATEGORY_DRIFT, CATEGORY_FORMAT, CATEGORY_INTEGRITY, CATEGORY_GAP,
)

FORMAT_VERSION = 1
TOOL = "basemark"
DEFAULT_BASELINE = ".imago"

# Maximum baseline size: baselines are small JSON documents; a larger one is
# a sign of corruption or an attack (matching the signing layer's 5 MiB cap).
MAX_BASELINE_BYTES = 5 * 1024 * 1024


class BaselineError(ValueError):
    """Baseline cannot be read, written, or is malformed/unsupported."""


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def hash_text(text: str, fmt: str, strip_fields=()) -> str:
    """Canonical SHA-256 of text under format `fmt`, with optional extra
    `--strip-field` dotted paths applied (JSON-object formats only).

    Uniform text entry point: the vendored iamjson module keeps the reference
    value-based `canonical_hash(value)`, so its text form is
    `canonical_hash_text`. The other canonicalizers name it `canonical_hash`.
    """
    mod = module_for(fmt)
    if not strip_fields:
        fn = getattr(mod, "canonical_hash_text", None)
        return fn(text) if fn else mod.canonical_hash(text)
    if fmt == IAMJSON:
        value = mod.parse(text)
        for dotted in strip_fields:
            strip_field(value, dotted)
        return mod.canonical_hash(value)
    if fmt == KUBERNETES:
        return mod.hash_with_strip(text, strip_fields)
    return mod.canonical_hash(text)  # dockerfile/nginx: strip is a no-op


def _override_for(rel: str, fmt_override, format_overrides):
    if format_overrides and rel in format_overrides:
        return format_overrides[rel]
    return fmt_override


def build_entries(paths, include=None, exclude=None, fmt_override=None,
                  strip_fields=(), format_overrides=None):
    """Hash every recognized config file under `paths`.

    Returns (entries, gaps): entries is {rel_posix: entry}; gaps is a list of
    (rel_posix, message) for files that look like config but could not be
    canonicalized (fail-closed -- the caller decides whether to fail or emit
    a coverage-gap finding).
    """
    entries: dict[str, dict] = {}
    gaps: list[tuple[str, str]] = []
    for rel, p in discover.iter_files(paths, include, exclude):
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # unreadable or binary: outside basemark's scope
        fmt = discover.detect_format(
            text, rel,
            hint=_override_for(rel, fmt_override, format_overrides),
        )
        if fmt is None:
            continue
        try:
            digest = hash_text(text, fmt, strip_fields)
        except CanonError as exc:
            gaps.append((rel, str(exc)))
            continue
        entries[rel] = {
            "format": fmt,
            "sha256": digest,
            "format_version": SPEC_VERSIONS[fmt],
        }
    return dict(sorted(entries.items())), gaps


# ---------------------------------------------------------------------------
# Baseline document: build, write, load, validate
# ---------------------------------------------------------------------------

def document(entries: dict, timestamp=None, options=None) -> dict:
    doc = {
        "version": FORMAT_VERSION,
        "tool": TOOL,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "format_versions": dict(SPEC_VERSIONS),
        "entries": entries,
    }
    if options:
        doc["options"] = options
    return doc


def parse_options(raw: bytes) -> dict:
    """Recorded scan options from bytes that already passed parse_bytes()."""
    options = json.loads(raw.decode("utf-8")).get("options", {})
    if not isinstance(options, dict):
        raise BaselineError("baseline options is not an object")
    fmt = options.get("format")
    strips = options.get("strip_fields", [])
    overrides = options.get("format_overrides", {})
    if (fmt not in (None, *FORMATS)
            or not isinstance(strips, list)
            or not all(isinstance(s, str) for s in strips)
            or not isinstance(overrides, dict)
            or not all(v in FORMATS for v in overrides.values())):
        raise BaselineError("baseline options are malformed")
    return options


def write(path, doc: dict) -> None:
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    _atomic_write(path, text.encode("utf-8"))


def _atomic_write(path, data: bytes) -> None:
    """Write `data` to `path` via temp file + fsync + atomic rename.

    A crash mid-write must not leave a truncated `.imago` that then fails to
    parse on the next check.
    """
    import os
    import tempfile
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                               dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load(path) -> dict:
    """Load and validate a baseline document, returning its entries dict."""
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise BaselineError(f"{path}: cannot read baseline: {exc}") from exc
    return parse_bytes(raw, source=str(path))


def parse_bytes(raw: bytes, source: str = "baseline") -> dict:
    """Validate raw baseline bytes and return the entries dict.

    Split from load() so a caller can verify a signature over the exact bytes
    it then parses (no TOCTOU window between the two reads).
    """
    if len(raw) > MAX_BASELINE_BYTES:
        raise BaselineError(f"{source}: baseline exceeds {MAX_BASELINE_BYTES}-byte limit")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"{source}: cannot parse baseline: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != FORMAT_VERSION:
        raise BaselineError(f"{source}: unsupported baseline format (version != {FORMAT_VERSION})")
    if data.get("tool") not in (None, TOOL):
        raise BaselineError(f"{source}: baseline was written by {data.get('tool')!r}, not basemark")
    entries = data.get("entries")
    if not isinstance(entries, dict):
        raise BaselineError(f"{source}: baseline has no entries object")
    for name, entry in entries.items():
        _validate_entry(name, entry)
    return entries


def _validate_entry(name, entry) -> None:
    if not isinstance(entry, dict):
        raise BaselineError(f"{name!r}: entry is not an object")
    digest = entry.get("sha256")
    if (not isinstance(digest, str) or len(digest) != 64
            or set(digest) - set("0123456789abcdef")):
        raise BaselineError(f"{name!r}: malformed sha256")
    fmt = entry.get("format")
    if fmt not in FORMATS:
        raise BaselineError(f"{name!r}: unknown format {fmt!r}")
    recorded = entry.get("format_version")
    if recorded is not None and recorded != SPEC_VERSIONS[fmt]:
        raise BaselineError(
            f"{name!r}: recorded under format version {recorded!r}, "
            f"current is {SPEC_VERSIONS[fmt]!r} (hash may mean something else)"
        )


# ---------------------------------------------------------------------------
# Comparison -> findings
# ---------------------------------------------------------------------------

def compare(recorded: dict, current: dict) -> list[dict]:
    """Diff recorded and current entries, returning basemark finding dicts."""
    findings: list[dict] = []
    for name in sorted(set(recorded) | set(current)):
        old, new = recorded.get(name), current.get(name)
        if old is None:
            findings.append(_added(name, new))
        elif new is None:
            findings.append(_removed(name, old))
        elif old["format"] != new["format"]:
            findings.append(_format_change(name, old, new))
        elif old["sha256"] != new["sha256"]:
            findings.append(_changed(name, old, new))
    return findings


def _changed(name, old, new):
    return {
        "subtype": "DRIFT",
        "severity": sev.DRIFT_CHANGED,
        "category": CATEGORY_DRIFT,
        "title": f"configuration drifted from baseline: {name}",
        "description": (
            "The canonical hash of this file differs from the recorded baseline. "
            "Review the change and, if intended, re-record with `basemark baseline`."
        ),
        "location": name,
        "evidence": f"baseline {old['sha256'][:12]}… -> current {new['sha256'][:12]}…",
        "format": old["format"],
        "baseline_hash": old["sha256"],
        "current_hash": new["sha256"],
    }


def _removed(name, old):
    return {
        "subtype": "DRIFT",
        "severity": sev.DRIFT_REMOVED,
        "category": CATEGORY_DRIFT,
        "title": f"tracked configuration removed: {name}",
        "description": (
            "This file was in the baseline but no longer exists. Its absence "
            "removes coverage; confirm the deletion was intended and re-record."
        ),
        "location": name,
        "evidence": f"baseline {old['sha256'][:12]}…",
        "format": old["format"],
        "baseline_hash": old["sha256"],
    }


def _added(name, new):
    return {
        "subtype": "DRIFT",
        "severity": sev.DRIFT_ADDED,
        "category": CATEGORY_DRIFT,
        "title": f"new configuration not in baseline: {name}",
        "description": (
            "This file is present in the scan but was not recorded in the "
            "baseline. If intended, add it with `basemark baseline`."
        ),
        "location": name,
        "evidence": f"current {new['sha256'][:12]}…",
        "format": new["format"],
        "current_hash": new["sha256"],
    }


def _format_change(name, old, new):
    return {
        "subtype": "FMT",
        "severity": sev.FORMAT_CHANGE,
        "category": CATEGORY_FORMAT,
        "title": f"configuration format changed: {name}",
        "description": (
            f"Recorded as {old['format']} but now detected as {new['format']}. "
            "A format change can be an evasion attempt; confirm it is intended."
        ),
        "location": name,
        "evidence": f"{old['format']} -> {new['format']}",
        "format": new["format"],
        "baseline_format": old["format"],
    }


def gap_finding(rel: str, message: str):
    """BM-GAP-001: a recognized config file could not be canonicalized."""
    return {
        "subtype": "GAP",
        "severity": sev.GAP,
        "category": CATEGORY_GAP,
        "title": f"configuration could not be canonicalized: {rel}",
        "description": (
            f"Basemark recognized this file as configuration but could not produce "
            f"a canonical hash: {message}. Nothing was silently skipped; fix "
            "the file or re-record the baseline."
        ),
        "location": rel,
        "evidence": message,
        "non_scored": True,
    }


def no_baseline_finding():
    """BM-GAP-002: no baseline exists, so drift cannot be evaluated."""
    return {
        "subtype": "GAP",
        "severity": sev.GAP,
        "category": CATEGORY_GAP,
        "title": "no baseline exists — nothing to compare against",
        "description": (
            "No .imago baseline was found. Record one with `basemark baseline` "
            "before drift can be detected."
        ),
        "location": DEFAULT_BASELINE,
        "non_scored": True,
    }


def integrity_finding(path: str, message: str):
    """BM-INT-001: baseline signature present but could not be verified."""
    return {
        "subtype": "INT",
        "severity": sev.INTEGRITY,
        "category": CATEGORY_INTEGRITY,
        "title": f"baseline signature failed to verify: {path}",
        "description": (
            f"A signature is present for the baseline but could not be verified: "
            f"{message}. The baseline may have been tampered with."
        ),
        "location": path,
        "evidence": message,
    }
