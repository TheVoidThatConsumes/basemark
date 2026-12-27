<h1 align="center">Basemark</h1>



Basemark canonicalizes security-sensitive configuration into a deterministic form **before** hashing it, so a change that only touches formatting, key order, or whitespace never registers as drift while every *semantic* change does. It records these hashes in a signed baseline (`.imago`) and exits non-zero when any tracked file changes, is removed, changes format, or stops being hashable.

Supported formats:

| Format | Canonicalization |
|--------|------------------|
| AWS IAM JSON | frozen spec v1.0 (RFC 8785 + Unicode code-point key order, top-level `id` stripped) |
| Dockerfile / Containerfile | structural tokenizer (directives honoured, continuations joined, heredocs, exec-form JSON) |
| Kubernetes manifest (YAML/JSON) | YAML 1.1 parse, duplicate/non-string keys rejected, server-injected metadata + `status` stripped |
| nginx configuration | block-structure tokenizer (order preserved, quoted args and `$vars` kept, two-space indent) |



## Quick start

```console
$ basemark baseline            # hash recognized config, write .imago
recorded 4 configuration file(s) in .imago

$ basemark check               # compare the tree against .imago
basemark: clean — no drift detected

$ echo '{"Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": "*"}]}' > policy.json
$ basemark check
basemark: 1 finding(s)
  BM-DRIFT-001   HIGH     config-drift
      configuration drifted from baseline: policy.json
      baseline 1d4e… -> current 9b2f…
```

Exit codes: `0` clean, `1` findings present (drift, coverage gap, or integrity), `2` usage/input error.

## Commands

```
basemark baseline [PATH...]        record a baseline (default: .imago)
basemark check [PATH...]           compare against the baseline; exit 1 on drift
basemark sign [--key PATH]         sign the baseline  -> .imago.sig
basemark verify                    verify the baseline signature
basemark [PATH...]                 alias for `basemark check`
```

`basemark check --json` emits the shared Gossamer finding envelope (`schema/finding-envelope.schema.json`), which is what `gossamer audit` consumes.

### Common flags

- `--baseline PATH` — baseline path (default `.imago`).
- `--format {iamjson,dockerfile,kubernetes,nginx}` — force all files to a format (bypasses detection).
- `--format-override PATH:FMT` — force one file to a format (repeatable).
- `--strip-field DOTTED` — remove a dotted field before hashing (JSON-object formats; repeatable).
- `--include GLOB` / `--exclude GLOB` — filter scanned paths (repeatable).
- `--require-signature` (check) — fail if the baseline has no signature. Implied when an allowed_signers file is configured.

`baseline` records `--format`, `--strip-field` and `--format-override` in the
baseline document; `check` reuses those recorded options unless the same flag
is passed explicitly.

### Discovery is content-aware

Basemark does not guess format from file extension alone. Each canonicalizer exposes a conservative `detect(text)`, and basemark asks them in priority order (`Dockerfile`/`Containerfile`/`nginx.conf` names are matched first). A file not claimed by any is outside basemark's scope and is neither baselined nor scanned, and at such never produces a wrong hash.

Files that *look* like configuration but cannot be canonicalized (invalid JSON, duplicate YAML keys, unbalanced nginx braces) become **coverage-gap findings** (`non_scored: true`), not silent skips.




## Installation

```console
$ pip install basemark
```

Requires Python 3.10+ and OpenSSH's `ssh-keygen` (for signing/verification only). The sole dependency is `pyyaml>=6.0`.

## Integration with gossamer-suite

Basemark is a member of the [gossamer-suite](https://github.com/TheVoidThatConsumes/gossamer-suite). The suite's registry invokes `basemark check --json` (finding prefix `BM-`) and validates the envelope against its schema. See `DECISIONS.md` for the design record.

## Development

```console
$ pip install -e '.[dev]'
$ pytest
```

The canonicalizers are verified against the frozen reference fixtures vendored from `gossamer-suite/specs/fixtures`, so a hash dispute always cites the spec and both sides can reproduce it.

## License

Apache-2.0. See `LICENSE`.
