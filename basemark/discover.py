"""Content-aware format discovery and file walking for basemark.

Basemark discovers configuration files by content, not extension: each
canonicalizer exposes a conservative `detect(text)` and basemark asks them in a
fixed priority order. A file no canonicalizer claims is simply outside basemark's
scope (like tokenwatch skipping binary files) -- it is neither baselined nor
scanned, and never produces a wrong hash.

Filename hints short-circuit the content sniff for the two unambiguous names
(Dockerfile/Containerfile, nginx.conf); everything else is content-driven.
"""

from __future__ import annotations

import fnmatch
import os
import stat
from pathlib import Path

from basemark.canon import IAMJSON, DOCKERFILE, KUBERNETES, NGINX, FORMATS
from basemark.canon import iamjson, dockerfile, kubernetes, nginx

# Directories we never walk into: VCS internals, build/dependency noise, and
# basemark's own ledger workspace.
DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".superpowers",
    "vendor", "target", ".idea", ".vscode",
}

# Files that are never configuration, regardless of content.
DEFAULT_EXCLUDE_FILES = {
    ".imago", ".imago.sig",
    "package-lock.json", "yarn.lock", "poetry.lock", "Pipfile.lock",
}

# Extensions that are never readable config (binary or machine-generated).
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz",
    ".bz2", ".xz", ".7z", ".exe", ".dll", ".so", ".dylib", ".woff", ".woff2",
    ".ttf", ".otf", ".mp4", ".mp3", ".wav", ".bin", ".pyc", ".class", ".jar",
    ".db", ".sqlite", ".sqlite3", ".pem", ".key", ".crt", ".der", ".sig",
}

# Extensions that could hold one of basemark's four formats. Files with any other
# extension (source code, docs, lockfiles) are not walked: a drift detector
# tracks configuration, not a repo's .py/.md/.toml files, and source files
# frequently embed config examples as string literals that would otherwise be
# false positives. Extensionless files (Dockerfile, Containerfile) are always
# candidates; the per-format detectors decide the final assignment.
CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".conf", ".cfg", ".nginx"}

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MiB — cap canonicalization input

# Priority order for content sniffing. The four detectors are nearly disjoint
# (a Dockerfile starts with FROM/ARG, a manifest has apiVersion+kind, IAM is a
# Statement/Effect JSON object, nginx is directive/brace structure), so order
# only matters for the pathological overlaps.
_SNIFFERS = (
    (IAMJSON, iamjson.detect),
    (KUBERNETES, kubernetes.detect),
    (DOCKERFILE, dockerfile.detect),
    (NGINX, nginx.detect),
)


def detect_format(text: str, path: str | None = None, hint: str | None = None):
    """Return the format name for text, or None when no canonicalizer claims it.

    hint (from --format / --format-override) wins unconditionally. Filename
    hints for the two unambiguous names come next, then content sniffing.
    """
    if hint is not None:
        return hint
    if path:
        name = Path(path).name
        if name == "Dockerfile" or name.startswith("Dockerfile.") or name == "Containerfile":
            return DOCKERFILE
        if name == "nginx.conf":
            return NGINX
    for fmt, detector in _SNIFFERS:
        if detector(text):
            return fmt
    return None


def is_binary_path(path: Path) -> bool:
    return path.suffix.lower() in BINARY_EXTENSIONS


def is_config_candidate(path: Path) -> bool:
    """True when a path could hold one of basemark's four formats.

    Extensionless files and config extensions are candidates; anything else
    (source code, docs) is skipped. Explicitly-named paths bypass this filter
    in the walker (see iter_files), so `basemark baseline policy.txt` still works.
    """
    return path.suffix == "" or path.suffix.lower() in CONFIG_EXTENSIONS


def is_excluded_dir(name: str) -> bool:
    return name in DEFAULT_EXCLUDE_DIRS


def is_excluded_file(name: str) -> bool:
    return name in DEFAULT_EXCLUDE_FILES


def _matches(rel_path: str, patterns) -> bool:
    return any(fnmatch.fnmatch(rel_path, p) for p in patterns)


def iter_files(paths, include=None, exclude=None):
    """Yield candidate config files under `paths` as (rel_posix, Path).

    Walks directories recursively, skipping excluded dirs/files and binary
    extensions, capping size, and honouring --include/--exclude globs matched
    against the relative POSIX path. Yields paths relative to the scan root
    (the current working directory), matching how the reference baseline.py
    records paths.
    """
    include = include or []
    exclude = exclude or []
    seen = set()
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            if _eligible_file(p, include, exclude, explicit=True):
                key = _rel(p)
                if key not in seen:
                    seen.add(key)
                    yield key, p
            continue
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = [
                d for d in dirnames
                if not is_excluded_dir(d) and not _matches(
                    _rel(Path(dirpath) / d), exclude)
            ]
            for fn in filenames:
                fp = Path(dirpath) / fn
                if not _eligible_file(fp, include, exclude):
                    continue
                key = _rel(fp)
                if key not in seen:
                    seen.add(key)
                    yield key, fp


def _rel(path: Path) -> str:
    """Path relative to cwd, as a POSIX string (how baselines record paths)."""
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _eligible_file(path: Path, include, exclude, explicit: bool = False) -> bool:
    if not path.is_file():
        return False
    name = path.name
    if is_excluded_file(name):
        return False
    if is_binary_path(path):
        return False
    if not explicit and not is_config_candidate(path):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False  # skip symlinks, fifos, sockets, etc.
    if st.st_size > MAX_FILE_SIZE:
        return False
    rel = _rel(path)
    if include and not _matches(rel, include):
        return False
    if exclude and _matches(rel, exclude):
        return False
    return True
