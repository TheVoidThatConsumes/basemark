"""End-to-end CLI behaviour via cli.main() (returns exit codes; no subprocess)."""

from __future__ import annotations

import json

from basemark import cli


def _run(args, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    return cli.main(args)


def _write(tmp_path, rel, content):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return p


IAM = '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}]}'


def test_baseline_then_clean_check(tmp_path, monkeypatch):
    _write(tmp_path, "policy.json", IAM)
    _write(tmp_path, "Dockerfile", "FROM python:3.12\n")
    assert _run(["baseline", "."], monkeypatch, tmp_path) == 0
    assert (tmp_path / ".imago").is_file()
    assert _run(["check", "."], monkeypatch, tmp_path) == 0


def test_drift_exit_1(tmp_path, monkeypatch, capsys):
    _write(tmp_path, "policy.json", IAM)
    assert _run(["baseline", "."], monkeypatch, tmp_path) == 0
    _write(tmp_path, "policy.json",
           IAM.replace("s3:GetObject", "s3:PutObject"))
    assert _run(["check", "."], monkeypatch, tmp_path) == 1


def test_no_baseline_is_gap(tmp_path, monkeypatch, capsys):
    _write(tmp_path, "policy.json", IAM)
    assert _run(["check", ".", "--json"], monkeypatch, tmp_path) == 1
    out = capsys.readouterr().out
    report = json.loads(out)
    assert any(f["category"] == "coverage-gap" and f["non_scored"]
               for f in report["findings"])


def test_json_envelope_shape(tmp_path, monkeypatch, capsys):
    _write(tmp_path, "policy.json", IAM)
    _run(["baseline", "."], monkeypatch, tmp_path)
    capsys.readouterr()  # discard baseline output
    _write(tmp_path, "policy.json", IAM.replace("GetObject", "PutObject"))
    _run(["check", ".", "--json"], monkeypatch, tmp_path)
    report = json.loads(capsys.readouterr().out)
    assert report["tool"] == "basemark"
    assert report["schema_version"] == "1.0"
    assert report["findings"][0]["id"].startswith("BM-")
    assert report["summary"]["total"] == 1


def test_format_override_forces_format(tmp_path, monkeypatch, capsys):
    # A YAML file that detection would skip can be forced to kubernetes.
    _write(tmp_path, "weird.yaml", "kind: Pod\nmetadata:\n  name: web\n")
    assert _run(["baseline", "weird.yaml", "--format", "kubernetes"],
                monkeypatch, tmp_path) == 0
    assert _run(["check", "weird.yaml", "--format", "kubernetes"],
                monkeypatch, tmp_path) == 0


def test_format_change_detected(tmp_path, monkeypatch, capsys):
    _write(tmp_path, "pod.yaml", "apiVersion: v1\nkind: Pod\n")
    _run(["baseline", "."], monkeypatch, tmp_path)
    capsys.readouterr()  # discard baseline output
    _write(tmp_path, "pod.yaml", "server {\n  listen 80;\n}\n")
    assert _run(["check", ".", "--json"], monkeypatch, tmp_path) == 1
    r = json.loads(capsys.readouterr().out)
    assert any(f["category"] == "config-format-change" for f in r["findings"])


def test_strip_field(tmp_path, monkeypatch):
    base = '{"Version": "x", "Statement": [], "id": "nope"}'
    _write(tmp_path, "p.json", base)
    _run(["baseline", ".", "--strip-field", "id"], monkeypatch, tmp_path)
    # same content modulo the stripped field -> clean
    _write(tmp_path, "p.json", '{"id": "different", "Statement": [], "Version": "x"}')
    assert _run(["check", ".", "--strip-field", "id"], monkeypatch, tmp_path) == 0


def test_baseline_info(tmp_path, monkeypatch, capsys):
    _write(tmp_path, "policy.json", IAM)
    _run(["baseline", "."], monkeypatch, tmp_path)
    assert _run(["baseline", "--info"], monkeypatch, tmp_path) == 0
    assert "iamjson" in capsys.readouterr().out


def test_usage_error_exit_2(tmp_path, monkeypatch):
    # argparse rejects an invalid --format choice by raising SystemExit(2).
    import pytest as _pytest
    with _pytest.raises(SystemExit) as exc:
        _run(["check", ".", "--format", "bogus"], monkeypatch, tmp_path)
    assert exc.value.code == 2


def test_tampered_signed_baseline_reports_integrity_and_drift(tmp_path, monkeypatch, capsys):
    """The signature and the compared baseline must be the same read: a
    tampered signed baseline yields BOTH an integrity finding and drift."""
    import shutil
    import subprocess
    import pytest as _pytest
    if shutil.which("ssh-keygen") is None:
        _pytest.skip("ssh-keygen not available")

    _write(tmp_path, "policy.json", IAM)
    assert _run(["baseline", "."], monkeypatch, tmp_path) == 0

    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key), "-q"],
                   check=True)
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "allowed_signers").write_text(
        f"alice@example.com { (key.with_suffix('.pub')).read_text().strip() }\n")
    assert _run(["sign", "--key", str(key)], monkeypatch, tmp_path) == 0

    # Tamper the baseline: change an entry's hash.
    import json
    baseline = tmp_path / ".imago"
    doc = json.loads(baseline.read_text())
    doc["entries"]["policy.json"]["sha256"] = "f" * 64
    baseline.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")

    capsys.readouterr()  # discard baseline/sign output
    assert _run(["check", ".", "--json", "--require-signature",
                 "--allowed-signers", ".github/allowed_signers",
                 "--identity", "alice@example.com"],
                monkeypatch, tmp_path) == 1
    r = json.loads(capsys.readouterr().out)
    cats = {f["category"] for f in r["findings"]}
    assert "artifact-integrity" in cats
    assert "config-drift" in cats
