# Changelog

All notable changes to basemark are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-26

Initial release.

### Added

- Canonicalization for four configuration formats, each pinned to a spec:
  - IAM JSON (frozen spec v1.0 — RFC 8785 numbers, Unicode code-point key
    order, top-level `id` stripped).
  - Dockerfile / Containerfile (structural tokenizer — parser directives,
    continuations, heredocs, exec-form JSON, `FROM … AS`).
  - Kubernetes manifests (YAML 1.1 with duplicate/non-string key rejection,
    server-injected `metadata`/`status` stripped).
  - nginx configuration (block-structure tokenizer — order preserved, quoted
    args and `$vars` kept, two-space indent).
- `.imago` baseline: record the canonical hash of every recognized config
  file, compare on `basemark check`, and detect added/removed/changed/format-changed.
- Content-aware discovery (format sniffing, not extension-only) with
  `--format`, `--format-override`, `--strip-field`, `--include`/`--exclude`.
- Ed25519 detached-signature signing and verification of the baseline via
  `ssh-keygen` (namespace `basemark-imago@TheVoidThatConsumes`), with an optional
  `--require-signature` gate.
- Gossamer finding envelope (`basemark check --json`, `BM-` prefix) for
  `gossamer audit` integration.
- Exit-code contract: `0` clean, `1` findings, `2` usage/input error.

### Security

- Fail-closed canonicalization: invalid JSON, duplicate keys, `NaN`/`Infinity`,
  lone surrogates, duplicate/non-string YAML keys, and unbalanced nginx braces
  become coverage-gap findings, never silently coerced hashes.
- Untrusted input is bounded (10 MiB per file, 5 MiB baseline), symlinks are
  skipped via `lstat`, writes are atomic, and the `ssh-keygen` subprocess runs
  with fixed argv and a timeout.
- Baseline signature is verified over the exact bytes that are compared (no
  TOCTOU window).
