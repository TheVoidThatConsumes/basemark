# Releasing basemark

## Signing key

The `.imago` baseline is signed with the dedicated basemark release key,
`basemark-release-ed25519`, held in the maintainer's signing-keys directory
(`/mnt/signing-keys/suite-secrets/`). The private key is never committed;
`.github/allowed_signers` carries its public half under principal
`lyricalluxor@gmail.com` and namespace `basemark-imago@TheVoidThatConsumes`.

Re-sign after any baseline change (a maintainer action — the key never enters
CI):

```
basemark sign --key /mnt/signing-keys/suite-secrets/basemark-release-ed25519
```

The namespace `basemark-imago@TheVoidThatConsumes` must not change: it is what
prevents a tokenwatch/pipewatch signature (namespace `file`) from being
replayed against a basemark baseline.

## Version bump

`__version__` in `basemark/_version.py` and `version` in `pyproject.toml` move
together; `tests/test_packaging.py` pins them. Bump both, commit, and tag
`vX.Y.Z` — the release workflow asserts the tag equals the package version.

## Build and publish

Publishing is tag-triggered via `.github/workflows/release.yml` using PyPI
**Trusted Publishing** (OIDC — no API token) with a PEP 740 provenance
attestation on every artifact. To cut a release:

```
git tag -a v0.1.0 -m "basemark 0.1.0"
git push origin v0.1.0
```

The workflow runs the test suite, checks the tag against the version, builds,
and publishes. Register the trusted publisher on PyPI once (owner/maintainer
→ Publishing → add a new pending publisher for this repo + release.yml).

To build locally without publishing:

```
python -m build
```
