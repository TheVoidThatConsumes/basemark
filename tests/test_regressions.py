import pytest

from basemark.cli import main

POLICY = '{"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}], "Meta": 1}'


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BASEMARK_ALLOWED_SIGNERS", raising=False)
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "policy.json").write_text(POLICY)
    return tmp_path


def test_unsigned_baseline_fails_when_anchor_is_configured(repo):
    (repo / ".github").mkdir()
    (repo / ".github" / "allowed_signers").write_text("me ssh-ed25519 AAAA\n")
    assert main(["baseline"]) == 0
    assert main(["check"]) == 1


def test_bare_path_and_leading_flags(repo, capsys):
    assert main(["baseline"]) == 0
    assert main(["app"]) == 0
    capsys.readouterr()
    assert main(["--json", "check"]) == 0
    assert capsys.readouterr().out.lstrip().startswith("{")
    assert main(["--require-signature", "check"]) == 1


def test_scan_options_are_recorded(repo):
    assert main(["baseline", "--strip-field", "Meta"]) == 0
    assert main(["check"]) == 0
