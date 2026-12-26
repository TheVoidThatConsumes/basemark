"""Contract verification for basemark.canon (the shared canonicalizer surface).

Every canonicalizer module exposes detect/canonicalize/canonical_hash and the
format registry resolves lazily. These tests pin the contract so future
canonicalizers cannot silently break it.
"""

from __future__ import annotations

from basemark import canon
from basemark.canon import CanonError, sha256_hex


def test_sha256_hex_is_lowercase_64_chars():
    digest = sha256_hex(b"abc")
    assert digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_canonerror_messages_include_line():
    err = CanonError("bad token", line=42)
    assert "line 42" in str(err)
    assert err.line == 42


def test_canonerror_is_a_valueerror():
    assert issubclass(CanonError, ValueError)


def test_format_constants():
    assert canon.FORMATS == ("iamjson", "dockerfile", "kubernetes", "nginx")
    assert set(canon.SPEC_VERSIONS) == set(canon.FORMATS)
    assert all(v == "1.0" for v in canon.SPEC_VERSIONS.values())


def test_module_for_resolves_each_format():
    for fmt in canon.FORMATS:
        mod = canon.module_for(fmt)
        assert mod is not None, fmt
        for attr in ("detect", "canonicalize", "canonical_hash"):
            assert callable(getattr(mod, attr)), f"{fmt}.{attr}"


def test_module_for_unknown_returns_none():
    assert canon.module_for("nope") is None


def test_every_module_exposes_spec_version():
    for fmt in canon.FORMATS:
        mod = canon.module_for(fmt)
        assert mod.SPEC_VERSION == canon.SPEC_VERSIONS[fmt], fmt
