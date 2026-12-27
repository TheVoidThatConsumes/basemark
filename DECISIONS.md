# Decisions

Basemark is the Gossamer suite's configuration-drift detector. This file records
the design decisions that are not obvious from the code, each with the
trade-off it accepts.

## 1. Semantic canonicalization, not semantic diff

Basemark hashes the **canonical form** of a configuration file, not the raw bytes
and not a parsed semantic diff. Rationale: raw-byte hashing flags every
formatting change (false positives that train people to ignore the signal),
while a semantic diff requires per-format knowledge of *which* differences
matter — and the canonicalizers would have to encode exactly that knowledge
anyway. Canonicalize-then-hash gives one deterministic, spec-pinned algorithm
per format, reproducible by both sides of any hash dispute.

Consequence: two semantically equivalent files hash identically; any semantic
change changes the hash. Reordering an IAM statement array is *not* semantic
(statement order can matter), so it is preserved and flagged — false
positives on a harmless reorder are accepted over false negatives that hide a
real operator change.

## 2. OpenSSH detached signatures, not Sigstore/in-toto/cosign

The `.imago` baseline is signed with `ssh-keygen -Y sign` over a namespaced
detached signature, the same mechanism tokenwatch and pipewatch use.
Rationale: it keeps basemark dependency-free (no Python crypto library, no
network), reuses a trust anchor operators already hold (an `allowed_signers`
file), and the `-f`/`-s`/`-n` flags are shell-free by construction. Sigstore
would add a network dependency to a tool whose check path must be fully
offline, and in-toto is for build provenance, not baseline integrity.

Consequence: signature verification needs `ssh-keygen` on PATH and an
`allowed_signers` file. A signature that is present but cannot be verified is
`BM-INT-001` (fail closed). A missing signature is refused whenever an
`allowed_signers` anchor is configured, and `--require-signature` refuses it
even without an anchor; unsigned repositories with no anchor keep working.

## 3. Namespaced signing from day one

Basemark's signing namespace is `basemark-imago@TheVoidThatConsumes`, deliberately
distinct from tokenwatch/pipewatch's `file`. Rationale: without a namespace,
a signature over one file is replayable against another file of identical
bytes, so a tokenwatch baseline signature could authenticate a crafted basemark
baseline. tokenwatch/pipewatch should adopt their own namespaces
(`tw-baseline@…`, `pw-baseline@…`) in a future release, with a dual-verify
migration (accept both namespaces, then reject the old one) before any
hard cutover.

## 4. The `.imago` name

`.imago` is basemark-specific lingo (the Latin root for "image"/"copy" — the
recorded copy of a known-good state), chosen because basemark is multi-format and
does not share the `tw.bsl` / `pw.bsl` baseline convention of its
single-format siblings. It is hidden (dotfile) because it is tool-owned
metadata, not something a human edits; `basemark baseline --info` is the read
path.

## 5. One external dependency: PyYAML

Basemark adds only `pyyaml>=6.0` to the suite's footprint, and only for
Kubernetes manifests. Rationale: YAML 1.1 semantics (bools `yes`/`on`, null,
anchors) are load-bearing for Kubernetes and non-trivial to reimplement
correctly; PyYAML is already in pipewatch's tree, so the suite's dependency
surface does not grow. Dockerfile and nginx canonicalizers are stdlib-only
tokenizers; IAM JSON is stdlib `json` plus RFC 8785 number formatting.

## 6. Fail-closed parse rejection, never coercion

A file that looks like configuration but cannot be canonicalized — invalid
JSON, duplicate object keys, `NaN`/`Infinity`, lone surrogates, duplicate or
non-string YAML keys, unbalanced nginx braces — raises `CanonError` and
becomes a **coverage-gap** finding (`non_scored: true`), never a silent skip
and never a coerced hash. Rationale: for a drift detector, a silently wrong
hash is the worst possible failure — it reports "clean" on content it could
not understand. PyYAML's `safe_load` accepts duplicate keys (last-wins) and
arbitrary hashable keys, so a custom `SafeLoader` subclass rejects both;
`yaml.load` (arbitrary code execution) is never used.

## 7. Content-aware discovery, not extension-only

Format is decided by each canonicalizer's conservative `detect(text)`, with
filename hints only for the two unambiguous names (`Dockerfile`,
`Containerfile`, `nginx.conf`). Rationale: extensions lie (`policy.txt`
containing IAM JSON, a `Dockerfile.prod`), and claiming a file we cannot
canonicalize would produce a wrong hash. A file no canonicalizer claims is
simply outside basemark's scope.

## 8. Severity by finding kind, not by field

Basemark compares canonical hashes and cannot attribute a change to a specific
field without re-diffing, so severity is assigned by finding *kind*:
drift=HIGH, removal=MEDIUM (coverage loss), addition=LOW (scope expansion),
format-change=HIGH (possible evasion), integrity=HIGH, gap=HIGH placeholder
with `non_scored`. This is deliberately conservative — any semantic change to
tracked security configuration is worth a HIGH review.

## 9. Exit-code contract

`0` clean, `1` findings present, `2` usage/input error. Gap (`non_scored`)
and integrity findings force `1`; they are excluded from the aggregate's
severity roll-up but still fail a CI gate. Accepted findings (an allowlist)
are not implemented in v0.1.0.

## 10. Size and resource bounds

Canonicalization input is capped at 10 MiB per file; a baseline at 5 MiB; a
signed baseline at 5 MiB and a signature at 16 KiB; the `ssh-keygen`
subprocess has a 30 s timeout and fixed argv (no shell). Rationale: basemark
reads untrusted files, and these bounds stop pathological input from
exhausting memory or CPU. Symlinks are skipped via `lstat`; signature and
baseline writes are atomic (`mkstemp` + `os.replace`).

## 11. Baseline path relativity

Paths are recorded relative to the current working directory and stored as
POSIX strings, exactly as the reference `baseline.py` does. `record` and
`check` must be run from the same directory (or with the same path
spellings), which is the documented contract.

## Known gaps (accepted, per spec)

- `kind: List` items' `status` is not stripped (the spec strips top-level
  `status` only); baselining raw `kubectl get -o yaml` output would show
  constant drift from item-status churn.
- nginx `include` is not resolved (the included file is canonicalized on its
  own); a semantic change inside an included file is drift of *that* file.
- IAM ARN/condition-operator case equivalence, Kubernetes defaulted fields,
  and image-tag normalization are not modeled.
