"""Discovery: format detection and file walking."""

from __future__ import annotations

from pathlib import Path

from basemark import discover
from basemark.canon import IAMJSON, DOCKERFILE, KUBERNETES, NGINX


def test_detect_format_by_content():
    assert discover.detect_format('{"Statement": [], "Version": "2012-10-17"}') == IAMJSON
    assert discover.detect_format("apiVersion: v1\nkind: Pod\n") == KUBERNETES
    assert discover.detect_format("FROM python:3.12\n") == DOCKERFILE
    assert discover.detect_format("server {\n  listen 80;\n}\n") == NGINX


def test_detect_format_filename_hints():
    assert discover.detect_format("FROM x\n", path="Dockerfile") == DOCKERFILE
    assert discover.detect_format("FROM x\n", path="Containerfile") == DOCKERFILE
    assert discover.detect_format("server {\n}\n", path="nginx.conf") == NGINX


def test_detect_format_hint_overrides_content():
    # A forced format wins even when content says otherwise.
    assert discover.detect_format('{"Statement": []}', hint="dockerfile") == DOCKERFILE


def test_detect_format_unknown():
    assert discover.detect_format("hello world\n") is None
    assert discover.detect_format('{"name": "not iam"}') is None


def test_is_excluded_dir():
    assert discover.is_excluded_dir(".git")
    assert discover.is_excluded_dir("node_modules")
    assert not discover.is_excluded_dir("src")


def test_is_binary_path():
    assert discover.is_binary_path(Path("a.png"))
    assert discover.is_binary_path(Path("a.tar.gz"))
    assert not discover.is_binary_path(Path("Dockerfile"))
    assert not discover.is_binary_path(Path("a.yaml"))


def test_iter_files_skips_excluded_and_binary(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "secret.json").write_text('{"Statement": []}')
    (tmp_path / "img.png").write_bytes(b"\x89PNG")
    (tmp_path / "policy.json").write_text('{"Statement": [], "Version": "x"}')
    (tmp_path / "Dockerfile").write_text("FROM x\n")

    rels = sorted(rel for rel, _ in discover.iter_files(["."]))
    assert rels == ["Dockerfile", "policy.json"]


def test_iter_files_include_exclude(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.yaml").write_text("apiVersion: v1\nkind: A\n")
    (tmp_path / "b.yaml").write_text("apiVersion: v1\nkind: B\n")
    (tmp_path / "c.yaml").write_text("apiVersion: v1\nkind: C\n")

    rels = [rel for rel, _ in discover.iter_files(["."], include=["a*.yaml"])]
    assert rels == ["a.yaml"]
    rels = [rel for rel, _ in discover.iter_files(["."], exclude=["b.yaml"])]
    assert "b.yaml" not in rels


def test_iter_files_skips_source_extensions(tmp_path, monkeypatch):
    # A .py file containing real nginx syntax must NOT be walked (source code,
    # not configuration), even though its content would sniff as nginx.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "test_nginx.py").write_text(
        'SPEC_INPUT = """http {\n  server {\n    listen 80;\n  }\n}\n"""\n'
    )
    (tmp_path / "nginx.conf").write_text("http {\n  server {\n  }\n}\n")
    rels = sorted(rel for rel, _ in discover.iter_files(["."]))
    assert rels == ["nginx.conf"]


def test_iter_files_explicit_path_bypasses_extension_filter(tmp_path, monkeypatch):
    # An explicitly-named .txt file is still scanned (detection decides format).
    monkeypatch.chdir(tmp_path)
    (tmp_path / "policy.txt").write_text('{"Statement": [], "Version": "x"}')
    rels = [rel for rel, _ in discover.iter_files(["policy.txt"])]
    assert rels == ["policy.txt"]


def test_is_config_candidate():
    assert discover.is_config_candidate(Path("Dockerfile"))
    assert discover.is_config_candidate(Path("nginx.conf"))
    assert discover.is_config_candidate(Path("a.yaml"))
    assert discover.is_config_candidate(Path("a.json"))
    assert not discover.is_config_candidate(Path("a.py"))
    assert not discover.is_config_candidate(Path("README.md"))
