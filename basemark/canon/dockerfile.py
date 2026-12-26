"""Dockerfile canonical form v1.0 (spec: dockerfile-canonical-form.md).

A focused, stdlib-only tokenizer for Dockerfiles and Containerfiles. It
implements exactly what the canonical form spec requires and nothing more:
no variable expansion, no ENV/ARG resolution, no build evaluation. The
canonical form is structural -- two Dockerfiles that differ only in
formatting hash identically; any instruction or argument change changes the
hash.

Parsing follows BuildKit's observable behavior for the constructs the spec
names: parser directives (# escape=, # syntax=) at the top, line
continuations with comments dropped mid-continuation, heredocs consumed as
raw bodies (never parsed as instructions), and exec-form JSON detected only
when the whole comment-stripped argument is a JSON array of strings.

Security note: this module never executes anything, never resolves image
references, and treats every byte of input as untrusted data. Pathological
input (huge files, deeply weird quoting) is bounded by the caller's size
limits, not here.
"""

from __future__ import annotations

import json
import re

from basemark.canon import CanonError, sha256_hex

SPEC_VERSION = "1.0"

# Every instruction keyword BuildKit accepts, plus deprecated MAINTAINER
# (still common in the wild). Used for detection only -- canonicalization
# uppercases whatever keyword is present without validating it, so an
# unknown instruction is still hashed deterministically rather than
# silently dropped.
_INSTRUCTIONS = frozenset({
    "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE",
    "FROM", "HEALTHCHECK", "LABEL", "MAINTAINER", "ONBUILD", "RUN",
    "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR",
})

_DIRECTIVE_KEYS = frozenset({"syntax", "escape", "check"})
_DIRECTIVE_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$")

# A heredoc marker word: optional file descriptor, <<, optional -, then a
# bare or quoted name. Matches BuildKit's acceptance set: <<<EOF, << alone,
# and "<<EOF sh" (trailing junk) are NOT markers.
_HEREDOC_RE = re.compile(
    r"^(?P<fd>\d*)<<(?P<chomp>-?)\s*"
    r"(?:'(?P<sq>[A-Za-z_][A-Za-z0-9_]*)'"
    r"|\"(?P<dq>[A-Za-z_][A-Za-z0-9_]*)\""
    r"|(?P<bare>[A-Za-z_][A-Za-z0-9_]*))$"
)

_WS = " \t"


class _Instruction:
    """One parsed instruction: keyword, normalized args, attached heredocs."""

    __slots__ = ("keyword", "args", "heredocs", "line")

    def __init__(self, keyword, args, heredocs, line):
        self.keyword = keyword
        self.args = args
        # heredocs: list of (terminator_name, [body lines])
        self.heredocs = heredocs
        self.line = line


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def detect(text: str) -> bool:
    """True when text looks like a Dockerfile.

    Conservative content sniff: the first instruction (skipping blanks,
    comments and parser directives) must be FROM or ARG -- every valid
    Dockerfile starts with one of these (ARG is the only legal prefix
    before FROM). Filename-based detection lives in basemark.discover; this is
    the fallback for oddly-named files and the guard against claiming a
    non-Dockerfile.
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        first = line.split(None, 1)[0].upper()
        return first in ("FROM", "ARG")
    return False


# ---------------------------------------------------------------------------
# Quote-aware helpers
# ---------------------------------------------------------------------------

def _split_words(line: str) -> list[str]:
    """Split into whitespace-delimited words, quote-aware.

    Quotes (and their contents) are preserved in the returned words exactly
    as written: `"a  b"` is one word including its quotes. Used for heredoc
    marker detection and FROM-alias handling, where word boundaries matter.
    """
    words: list[str] = []
    buf: list[str] = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch in _WS:
            if buf:
                words.append("".join(buf))
                buf = []
            i += 1
            continue
        if ch == '"':
            buf.append(ch)
            i += 1
            while i < n:
                c = line[i]
                buf.append(c)
                if c == "\\" and i + 1 < n:
                    buf.append(line[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == "'":
            buf.append(ch)
            i += 1
            while i < n:
                c = line[i]
                buf.append(c)
                i += 1
                if c == "'":
                    break
            continue
        buf.append(ch)
        i += 1
    if buf:
        words.append("".join(buf))
    return words


def _normalize_args(args: str) -> str:
    """Collapse inter-argument whitespace, preserve quoted content, drop a
    trailing comment (spec sections 3, 4 and 7).

    A `#` starts a trailing comment only at the start of the argument text
    or after whitespace -- `RUN echo hi#there` keeps `hi#there` (one shell
    word), while `RUN echo hi # note` drops `# note`. Quote tracking is
    best-effort shell-style: an unterminated quote simply runs to the end
    of the logical line, which only affects whitespace collapsing (any
    non-whitespace change still changes the hash), never semantic content.
    """
    out: list[str] = []
    i, n = 0, len(args)
    while i < n:
        ch = args[i]
        if ch in _WS:
            j = i
            while j < n and args[j] in _WS:
                j += 1
            if j < n and args[j] == "#":
                break  # trailing comment: drop the rest
            if out:
                out.append(" ")
            i = j
            continue
        if ch == "#" and not out:
            break  # the entire argument text is a comment
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = args[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(args[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                c = args[i]
                out.append(c)
                i += 1
                if c == "'":
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out).rstrip()


def _canonical_args(keyword: str, raw_args: str) -> str:
    """Normalize one instruction's arguments (spec sections 4-6).

    Exec form (a JSON array of strings, after comment stripping) is
    re-serialized with the IAM-spec string rules -- json.dumps with
    ensure_ascii=False matches the spec's reference example exactly,
    including the ", " item separator -- so JSON-form whitespace is
    normalized while the form itself stays distinct from shell form.
    Shell form (`RUN [ -f /etc/passwd ]`, a JSON parse failure) is
    preserved verbatim after whitespace/comment normalization.
    """
    normalized = _normalize_args(raw_args)
    if normalized.startswith("["):
        try:
            value = json.loads(normalized)
        except ValueError:
            value = None
        if isinstance(value, list) and all(isinstance(x, str) for x in value):
            return json.dumps(value, ensure_ascii=False)
    if keyword == "FROM":
        normalized = _uppercase_from_alias(normalized)
    return normalized


def _uppercase_from_alias(args: str) -> str:
    """Uppercase the first standalone `as` word in a FROM argument list.

    Spec section 6: only the AS keyword is uppercased; the stage name is
    preserved case-sensitively (`FROM x AS build`, and in the pathological
    `FROM x as as` the second word -- the stage name -- stays lowercase).
    """
    words = _split_words(args)
    for i, word in enumerate(words):
        if word.lower() == "as":
            words[i] = "AS"
            break
    else:
        return args
    return " ".join(words)


def _heredoc_markers(line: str) -> list[tuple[str, bool]]:
    """(name, chomp) for every heredoc marker word in a logical line."""
    markers = []
    for word in _split_words(line):
        m = _HEREDOC_RE.match(word)
        if not m:
            continue
        name = m.group("sq") or m.group("dq") or m.group("bare")
        if name:
            markers.append((name, m.group("chomp") == "-"))
    return markers


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def _ends_with_continuation(line: str, escape: str) -> bool:
    """True when the line ends with an odd run of escape chars (BuildKit's
    continuation rule: a trailing escape continues the instruction, but an
    escaped escape -- `\\\\` at EOF with the default escape -- does not)."""
    stripped = line.rstrip(_WS)
    if not stripped.endswith(escape):
        return False
    count = 0
    while stripped.endswith(escape) and count < len(stripped):
        stripped = stripped[: -len(escape)]
        count += 1
    return count % 2 == 1


def parse(text: str) -> tuple[dict, list[_Instruction]]:
    """Parse a Dockerfile into (directives, instructions).

    directives maps directive key -> value (escape, syntax, check).
    Raises CanonError on an unterminated heredoc or a line that cannot be
    decoded; everything else is accepted and hashed deterministically.
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.replace("\r\n", "\n").split("\n")
    n = len(lines)

    # --- directive phase: the leading comment block only -----------------
    directives: dict[str, str] = {}
    idx = 0
    while idx < n:
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped:
            idx += 1
            # A blank line ends the directive block (BuildKit: directives
            # must precede everything, and a blank line is "everything").
            break
        if not stripped.startswith("#"):
            break
        m = _DIRECTIVE_RE.match(stripped[1:].strip())
        if m and m.group(1).lower() in _DIRECTIVE_KEYS:
            key = m.group(1).lower()
            if key in directives:
                # BuildKit warns on a duplicate directive; first one wins.
                pass
            else:
                directives[key] = m.group(2)
            idx += 1
            continue
        # A plain comment: directives may follow it only if BuildKit allows
        # interleaving -- it does not. The directive block is over.
        break

    escape = directives.get("escape", "\\")
    if escape not in ("\\", "`"):
        raise CanonError(
            f"invalid escape directive {escape!r} (must be \\ or `)", line=1
        )

    # --- main instruction loop -------------------------------------------
    instructions: list[_Instruction] = []
    while idx < n:
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        start_line = idx + 1  # 1-based, for error messages
        logical = raw
        idx += 1
        # Join continuations. Comment lines inside a continuation are
        # dropped entirely (BuildKit behavior, pinned by the spec's
        # parser lineage); blank lines join nothing.
        while _ends_with_continuation(logical, escape):
            logical = logical.rstrip(_WS)[: -len(escape)]
            if idx >= n:
                # Trailing escape at EOF: nothing to continue with.
                break
            nxt = lines[idx]
            idx += 1
            if not nxt.strip() or nxt.strip().startswith("#"):
                continue
            logical += nxt

        parts = logical.strip().split(None, 1)
        keyword = parts[0].upper()
        raw_args = parts[1] if len(parts) > 1 else ""
        args = _canonical_args(keyword, raw_args)

        # Heredoc bodies: raw lines consumed after the logical line, one
        # body per marker in marker order. Never parsed as instructions --
        # a heredoc'd `FROM evil/image` line must not plant a phantom
        # instruction in the stream.
        heredocs: list[tuple[str, list[str]]] = []
        for name, chomp in _heredoc_markers(logical):
            body: list[str] = []
            terminated = False
            while idx < n:
                bline = lines[idx]
                idx += 1
                compare = bline.lstrip("\t") if chomp else bline
                # A heredoc terminator may carry trailing whitespace after the
                # name (BuildKit tolerates it); strip CR and trailing blanks.
                if compare.rstrip("\r").rstrip() == name:
                    terminated = True
                    break
                body.append(bline.lstrip("\t") if chomp else bline)
            if not terminated:
                raise CanonError(
                    f"heredoc <<{name} is never terminated", line=start_line
                )
            heredocs.append((name, body))

        instructions.append(_Instruction(keyword, args, heredocs, start_line))

    return directives, instructions


# ---------------------------------------------------------------------------
# Canonical form
# ---------------------------------------------------------------------------

def canonicalize(text: str) -> bytes:
    """Canonical UTF-8 bytes of a Dockerfile (spec Algorithm steps 1-5).

    One instruction per line, keyword uppercased, arguments normalized,
    heredoc bodies verbatim after their instruction with the bare
    terminator name, every line ending in exactly one \\n, no blank lines,
    no comments, no parser directives.
    """
    _directives, instructions = parse(text)
    out: list[str] = []
    for ins in instructions:
        line = ins.keyword
        if ins.args:
            line += " " + ins.args
        out.append(line)
        for name, body in ins.heredocs:
            out.extend(body)
            out.append(name)
    if not out:
        return b""
    return ("\n".join(out) + "\n").encode("utf-8")


def canonical_hash(text: str) -> str:
    """SHA-256 hex digest of the canonical form (spec Algorithm step 6)."""
    return sha256_hex(canonicalize(text))
