# molt

Configuration drift detection for the [Gossamer](https://github.com/TheVoidThatConsumes/gossamer-suite) supply-chain security suite.

Molt canonicalizes security-sensitive configuration into a deterministic form **before** hashing it, so a change that only touches formatting, key order, or whitespace never registers as drift — while every *semantic* change does. It records the hashes in a signed baseline (`.imago`) and exits non-zero when any tracked file changes, is removed, changes format, or stops being hashable.

Supported formats:

| Format | Canonicalization |
|--------|------------------|
| AWS IAM JSON | frozen spec v1.0 (RFC 8785 + Unicode code-point key order, top-level `id` stripped) |
| Dockerfile / Containerfile | structural tokenizer (directives honoured, continuations joined, heredocs, exec-form JSON) |
| Kubernetes manifest (YAML/JSON) | YAML 1.1 parse, duplicate/non-string keys rejected, server-injected metadata + `status` stripped |
| nginx configuration | block-structure tokenizer (order preserved, quoted args and `$vars` kept, two-space indent) |

## Why molt?

Configuration drift is how a reviewed, known-good state quietly becomes something else — a tightened `securityContext` reverted, an IAM policy widened to `"Action": "*"`, an nginx `allow` rule dropped. A plain hash of the raw file flags *any* edit, including harmless reformatting, which trains people to ignore the signal. Molt hashes the **meaning**, not the bytes, so the signal stays clean.

## Quick start

```console
$ molt baseline            # hash recognized config, write .imago
recorded 4 configuration file(s) in .imago

$ molt check               # compare the tree against .imago
molt: clean — no drift detected

$ echo '{"Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": "*"}]}' > policy.json
$ molt check
molt: 1 finding(s)
  ML-DRIFT-001   HIGH     config-drift
      configuration drifted from baseline: policy.json
      baseline 1d4e… -> current 9b2f…
```

Exit codes: `0` clean, `1` findings present (drift, coverage gap, or integrity), `2` usage/input error.

## Commands

```
molt baseline [PATH...]        record a baseline (default: .imago)
molt check [PATH...]           compare against the baseline; exit 1 on drift
molt sign [--key PATH]         sign the baseline  -> .imago.sig
molt verify                    verify the baseline signature
molt [PATH...]                 alias for `molt check`
```

`molt check --json` emits the shared Gossamer finding envelope (`schema/finding-envelope.schema.json`), which is what `gossamer audit` consumes.

### Common flags

- `--baseline PATH` — baseline path (default `.imago`).
- `--format {iamjson,dockerfile,kubernetes,nginx}` — force all files to a format (bypasses detection).
- `--format-override PATH:FMT` — force one file to a format (repeatable).
- `--strip-field DOTTED` — remove a dotted field before hashing (JSON-object formats; repeatable).
- `--include GLOB` / `--exclude GLOB` — filter scanned paths (repeatable).
- `--require-signature` (check) — fail if the baseline has no signature.

### Discovery is content-aware

Molt does not guess format from file extension alone. Each canonicalizer exposes a conservative `detect(text)`, and molt asks them in priority order (`Dockerfile`/`Containerfile`/`nginx.conf` names are matched first). A file no canonicalizer claims is outside molt's scope — it is neither baselined nor scanned, and never produces a wrong hash.

Files that *look* like configuration but cannot be canonicalized (invalid JSON, duplicate YAML keys, unbalanced nginx braces) become **coverage-gap findings** (`non_scored: true`), not silent skips: molt fails closed.

## The `.imago` baseline

A single JSON document, one entry per tracked file:

```json
{
  "version": 1,
  "tool": "molt",
  "timestamp": "2026-12-26T12:00:00Z",
  "format_versions": {"iamjson": "1.0", "dockerfile": "1.0", "kubernetes": "1.0", "nginx": "1.0"},
  "entries": {
    "iam/policy.json": {"format": "iamjson", "sha256": "<64 hex>", "format_version": "1.0"}
  }
}
```

Paths are recorded relative to the current working directory, so pass the same spellings to `baseline` and `check` (both default to scanning `.`). An entry recorded under a different `format_version` is a hard error, not drift — the hash may mean something else.

## Signing and verification

The baseline is signed with an OpenSSH Ed25519 **detached signature** (`ssh-keygen -Y sign`), namespaced `molt-imago@TheVoidThatConsumes` so a signature from another tool can never be replayed against a molt baseline.

- **Trust anchor** — `.github/allowed_signers`, `$MOLT_ALLOWED_SIGNERS`, or `--allowed-signers PATH`. The signer identity defaults to the first principal in that file.
- **Sign** — `molt sign --key PATH` (a private key, or a `.pub` whose private half is in `ssh-agent`). The key is never read or printed.
- **Verify** — `molt verify`, or `molt check --require-signature` to fail when a signature is missing.

A signature that is present but cannot be verified raises `ML-INT-001` (`artifact-integrity`) — the baseline may have been tampered with. A missing signature is only a warning unless `--require-signature` is set, because the CI-side check is the mandatory gate and existing repositories must keep working.

## Installation

```console
$ pip install molt-cli
```

Requires Python 3.10+ and OpenSSH's `ssh-keygen` (for signing/verification only). The sole dependency is `pyyaml>=6.0` (Kubernetes parsing — the same package pipewatch already carries).

## Integration with gossamer-suite

Molt is a member of the [gossamer-suite](https://github.com/TheVoidThatConsumes/gossamer-suite). The suite's registry invokes `molt check --json` (finding prefix `ML-`) and validates the envelope against its schema. See `DECISIONS.md` for the design record.

## Development

```console
$ pip install -e '.[dev]'
$ pytest
```

The canonicalizers are verified against the frozen reference fixtures vendored from `gossamer-suite/specs/fixtures`, so a hash dispute always cites the spec and both sides can reproduce it.

## License

Apache-2.0. See `LICENSE`.
