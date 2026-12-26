"""Packaging metadata consistency: pyproject.toml and basemark._version must
move together, and the distribution/console-script wiring must be stable."""

from __future__ import annotations

import tomllib
from pathlib import Path

from basemark import __version__

ROOT = Path(__file__).resolve().parent.parent


def _pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_version_matches_pyproject():
    # A tag (vX.Y.Z) triggers the release workflow, which asserts tag ==
    # pyproject version; this pins pyproject version == __version__ so the
    # two cannot drift apart silently.
    assert _pyproject()["project"]["version"] == __version__


def test_distribution_and_script_names():
    project = _pyproject()["project"]
    assert project["name"] == "basemark"
    assert project["scripts"]["basemark"] == "basemark.cli:main"


def test_readme_and_license_declared():
    project = _pyproject()["project"]
    assert project["readme"] == "README.md"
    assert project["license"] == "Apache-2.0"
    assert (ROOT / "README.md").is_file()
    assert (ROOT / "LICENSE").is_file()
