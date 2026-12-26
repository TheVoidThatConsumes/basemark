"""Severity assignment rules for basemark findings.

Basemark compares canonical hashes, so it cannot attribute a drift to a specific
field without re-diffing. Severities are therefore assigned by finding *kind*
(drift/removal/addition/format-change/integrity/gap), not by which field
changed. This is deliberately conservative: any semantic change to tracked
security configuration is HIGH.
"""

from __future__ import annotations

# Schema-valid severities (schema/finding-envelope.schema.json).
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
INFO = "INFO"

# Finding kinds -> severity.
DRIFT_CHANGED = HIGH      # BM-DRIFT-001: tracked file's hash changed
DRIFT_REMOVED = MEDIUM    # BM-DRIFT-002: tracked file gone (coverage loss)
DRIFT_ADDED = LOW         # BM-DRIFT-003: new file not in baseline (scope expand)
FORMAT_CHANGE = HIGH      # BM-FMT-001: a tracked file's format changed (evasion)
INTEGRITY = HIGH          # BM-INT-001: baseline signature failed to verify
GAP = HIGH                # BM-GAP-*: non_scored placeholder (always gates)

# Order for stable finding sorting (most severe first).
RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
