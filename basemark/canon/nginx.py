"""nginx configuration canonical form v1.0 (spec: nginx-canonical-form.md).

Deterministic canonical form for nginx configuration so that formatting,
comments and brace placement do not change the hash, while any directive or
argument change does.

The tokenizer is block-structure aware: it produces a directive tree, then
re-emits it in order with the spec's whitespace rules (one directive per line,
two-space indentation per block level, `;` attached to the last argument, `{`
followed by a newline, empty blocks preserved as an empty brace pair).

Quoted tokens keep their quotes and content (spaces and `#` inside quotes are
not comments). Variable references (`$host`, `${name}`) are preserved verbatim
-- the braced form's `{`/`}` are part of the variable, not block delimiters.
`include` is not resolved (spec Input assumptions). No case folding.

Security: input is untrusted text, bounded by the caller's size limits. The
parser never executes anything and raises CanonError (fail closed) on
unbalanced braces rather than silently producing a wrong hash.
"""

from __future__ import annotations

from basemark.canon import CanonError, sha256_hex

SPEC_VERSION = "1.0"

# Conservative detection keywords: a directive name that can start a line.
# Detection is only a first-pass assignment; canonicalize() is authoritative.
_DETECT_KEYWORDS = frozenset({
    "http", "server", "location", "upstream", "events", "stream", "mail",
    "listen", "server_name", "proxy_pass", "proxy_set_header", "root",
    "index", "return", "rewrite", "if", "include", "worker_processes",
    "error_log", "access_log", "add_header", "set", "map", "geo", "limit_req",
    "limit_conn", "types", "log_format", "gzip", "try_files", "fastcgi_pass",
    "uwsgi_pass", "grpc_pass", "ssl_certificate", "ssl_certificate_key",
})

_STOP = " \t\r\n;#{}'\""  # unquoted-word terminator set


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

def _tokenize(text: str) -> list[tuple[str, str, int]]:
    """Split into (kind, value, line) tokens. kinds: 'w' word, ';' '{' '}'."""
    tokens: list[tuple[str, str, int]] = []
    i, n = 0, len(text)
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == ";":
            tokens.append((";", ";", line))
            i += 1
            continue
        if ch == "{":
            tokens.append(("{", "{", line))
            i += 1
            continue
        if ch == "}":
            tokens.append(("}", "}", line))
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            start_line = line
            buf = [ch]
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\n":
                    line += 1
                buf.append(c)
                if quote == '"' and c == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    closed = True
                    break
            if not closed:
                # Fail closed: an unterminated quote has no single meaning.
                raise CanonError("unterminated quoted string", line=start_line)
            tokens.append(("w", "".join(buf), start_line))
            continue
        # Unquoted word. `$` and its name are part of the word; the braced
        # `${name}` form's braces belong to the variable, not to a block.
        start_line = line
        buf: list[str] = []
        while i < n and text[i] not in _STOP:
            c = text[i]
            if c == "$" and i + 1 < n and text[i + 1] == "{":
                buf.append(c)
                j = i + 1
                while j < n and text[j] != "}":
                    buf.append(text[j])
                    j += 1
                if j < n:
                    buf.append("}")
                    i = j + 1
                else:
                    i = n  # unterminated ${ ... } — preserve the rest verbatim
                continue
            buf.append(c)
            i += 1
        tokens.append(("w", "".join(buf), start_line))
    return tokens


# ---------------------------------------------------------------------------
# Parser: directive tree
# ---------------------------------------------------------------------------

class _Simple:
    __slots__ = ("name", "args")
    def __init__(self, name, args):
        self.name = name
        self.args = args


class _Block:
    __slots__ = ("name", "args", "children")
    def __init__(self, name, args, children):
        self.name = name
        self.args = args
        self.children = children


def _parse_sequence(tokens, i, stop):
    nodes = []
    while i < len(tokens):
        kind, val, line = tokens[i]
        if kind == "}":
            if stop == "}":
                return nodes, i + 1
            raise CanonError("unexpected `}` (no matching block)", line=line)
        if kind == ";":
            i += 1  # stray empty directive: skip
            continue
        if kind == "{":
            raise CanonError("`{` without a directive name", line=line)
        # kind == "w": a directive name
        name = val
        i += 1
        args = []
        while i < len(tokens):
            k, v, _ = tokens[i]
            if k == "w":
                args.append(v)
                i += 1
            elif k == ";":
                i += 1
                nodes.append(_Simple(name, args))
                break
            elif k == "{":
                i += 1
                children, i = _parse_sequence(tokens, i, "}")
                nodes.append(_Block(name, args, children))
                break
            else:  # "}": block closed before `;` — malformed but recoverable
                nodes.append(_Simple(name, args))
                break
        else:
            nodes.append(_Simple(name, args))
    if stop == "}":
        raise CanonError("unterminated block (missing `}`)")
    return nodes, i


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def detect(text: str) -> bool:
    """True when text looks like nginx configuration.

    Requires a directive line: a known nginx keyword at the start of a line
    whose line ends in `;` or `{` (the nginx directive terminators). The
    terminator requirement is what keeps this conservative -- Python's `if x:`
    and `return y` end in `:` or a bare word, never `;`/`{`, so source code is
    not claimed as nginx.
    """
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or not stripped.endswith((";", "{")):
            continue
        first = stripped.split(None, 1)[0]
        if first in _DETECT_KEYWORDS:
            return True
    return False


# ---------------------------------------------------------------------------
# Canonical form
# ---------------------------------------------------------------------------

def _emit(node, indent, out):
    pad = "  " * indent
    head = node.name
    if node.args:
        head += " " + " ".join(node.args)
    if isinstance(node, _Simple):
        out.append(pad + head + ";")
    else:
        out.append(pad + head + " {")
        for child in node.children:
            _emit(child, indent + 1, out)
        out.append(pad + "}")


def canonicalize(text: str) -> bytes:
    """Canonical UTF-8 bytes of nginx configuration (spec Algorithm)."""
    tokens = _tokenize(text)
    nodes, _ = _parse_sequence(tokens, 0, None)
    if not nodes:
        return b""
    out: list[str] = []
    for node in nodes:
        _emit(node, 0, out)
    return ("\n".join(out) + "\n").encode("utf-8")


def canonical_hash(text: str) -> str:
    """SHA-256 hex digest of the canonical form (spec Algorithm step 4)."""
    return sha256_hex(canonicalize(text))
