"""Signing: pure helpers plus an optional end-to-end ssh-keygen round trip.

The ssh-keygen integration test is skipped when ssh-keygen is unavailable, so
the suite still runs on hosts without OpenSSH. Pure helpers (path resolution,
trust-anchor precedence, size bounds) are tested unconditionally.
"""

from __future__ import annotations

import shutil

import pytest

from basemark import signing
from basemark.signing import SignatureError

HAS_KEYGEN = shutil.which("ssh-keygen") is not None


# --- pure helpers ------------------------------------------------------------

def test_signature_path_is_sibling():
    assert str(signing.signature_path("/a/.imago")) == "/a/.imago.sig"


def test_resolve_allowed_signers_precedence(tmp_path, monkeypatch):
    monkeypatch.delenv("BASEMARK_ALLOWED_SIGNERS", raising=False)
    explicit = tmp_path / "explicit"
    explicit.write_text("alice key\n")
    # explicit wins
    assert signing.resolve_allowed_signers(explicit=str(explicit)) == explicit
    # env wins over default
    env_file = tmp_path / "env"
    env_file.write_text("bob key\n")
    monkeypatch.setenv("BASEMARK_ALLOWED_SIGNERS", str(env_file))
    assert signing.resolve_allowed_signers() == env_file
    # nothing configured -> None
    monkeypatch.delenv("BASEMARK_ALLOWED_SIGNERS")
    assert signing.resolve_allowed_signers(root=tmp_path) is None


def test_first_principal(tmp_path):
    f = tmp_path / "as"
    f.write_text("# comment\n\nalice ssh-ed25519 AAAA\nbob ssh-ed25519 BBBB\n")
    assert signing.first_principal(f) == "alice"


def test_first_principal_empty(tmp_path):
    f = tmp_path / "empty"
    f.write_text("# only comments\n")
    assert signing.first_principal(f) is None


def test_read_bounded_enforces_limit(tmp_path):
    f = tmp_path / "big"
    f.write_bytes(b"x" * 10)
    assert signing.read_bounded(f, 10, "file") == b"x" * 10
    with pytest.raises(SignatureError):
        signing.read_bounded(f, 9, "file")


def test_regular_file_rejects_symlink(tmp_path):
    real = tmp_path / "real"
    real.write_text("x")
    link = tmp_path / "link"
    link.symlink_to(real)
    assert signing._regular_file(real, "file") is True
    with pytest.raises(SignatureError):
        signing._regular_file(link, "file")


# --- end-to-end ssh-keygen round trip ---------------------------------------

@pytest.mark.skipif(not HAS_KEYGEN, reason="ssh-keygen not available")
def test_sign_and_verify_round_trip(tmp_path):
    key = tmp_path / "id_ed25519"
    import subprocess
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key), "-q"],
        check=True,
    )
    allowed = tmp_path / "allowed_signers"
    principal = "basemark@test"
    allowed.write_text(f"{principal} { (key.with_suffix('.pub')).read_text().strip() }\n")

    target = tmp_path / ".imago"
    target.write_text('{"version": 1, "entries": {}}\n')

    sig = signing.sign_detached(target, key=str(key))
    assert sig == tmp_path / ".imago.sig"
    assert sig.exists()

    # Verifies with the matching trust anchor.
    signing.verify_detached(
        target, allowed_signers=allowed, identity=principal,
    )

    # A tampered file fails verification (fail closed).
    target.write_text('{"version": 1, "entries": {"evil": {}}}\n')
    with pytest.raises(SignatureError):
        signing.verify_detached(
            target, allowed_signers=allowed, identity=principal,
        )
