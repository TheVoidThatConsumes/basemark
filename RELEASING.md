# Releasing molt

## Signing key

The `.imago` baseline is signed with the dedicated molt release key,
`molt-release-ed25519`, held in the maintainer's signing-keys directory
(`/mnt/signing-keys/suite-secrets/`). The private key is never committed;
`.github/allowed_signers` carries its public half under principal
`lyricalluxor@gmail.com` and namespace `molt-imago@TheVoidThatConsumes`.

Re-sign after any baseline change (a maintainer action — the key never enters
CI):

```
molt sign --key /mnt/signing-keys/suite-secrets/molt-release-ed25519
```

The namespace `molt-imago@TheVoidThatConsumes` must not change: it is what
prevents a tokenwatch/pipewatch signature (namespace `file`) from being
replayed against a molt baseline.

## Version bump

`__version__` in `molt/_version.py` and `version` in `pyproject.toml` move
together. Keep them in sync manually (no packaging test pins them yet).

## Build and publish

```
python -m build
python -m twine upload dist/*
```
