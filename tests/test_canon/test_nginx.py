"""nginx configuration canonicalizer verification against spec v1.0.

Normative spec: gossamer-suite/specs/nginx-canonical-form.md.
"""

from __future__ import annotations

import pytest

from basemark.canon import nginx as ngx
from basemark.canon import CanonError

# --- Spec reference example --------------------------------------------------

SPEC_INPUT = """# edge config
http    {
  server{
      listen 80;
      location / { return 301 https://$host$request_uri; }
  }
}
"""

SPEC_CANONICAL = (
    "http {\n"
    "  server {\n"
    "    listen 80;\n"
    "    location / {\n"
    "      return 301 https://$host$request_uri;\n"
    "    }\n"
    "  }\n"
    "}\n"
)


def test_spec_reference_example():
    assert ngx.canonicalize(SPEC_INPUT).decode("utf-8") == SPEC_CANONICAL


# --- Directive order preserved (spec §1) -------------------------------------

def test_directive_order_preserved():
    text = "a 1;\nb 2;\nc 3;\n"
    assert ngx.canonicalize(text).decode("utf-8") == "a 1;\nb 2;\nc 3;\n"


# --- Whitespace normalized, two-space indent (spec §3) -----------------------

def test_whitespace_normalized_and_indent():
    text = "http { server { listen   80; } }\n"
    assert ngx.canonicalize(text).decode("utf-8") == (
        "http {\n  server {\n    listen 80;\n  }\n}\n"
    )


# --- Arguments preserved exactly (spec §4) -----------------------------------

def test_quoted_args_preserved():
    text = 'set $x "has space and # hash";\n'
    assert ngx.canonicalize(text).decode("utf-8") == \
        'set $x "has space and # hash";\n'


def test_hash_inside_quotes_not_a_comment():
    text = 'add_header X "a#b";\n'
    assert ngx.canonicalize(text).decode("utf-8") == 'add_header X "a#b";\n'


def test_variables_preserved():
    text = "return 301 https://$host$request_uri;\n"
    assert ngx.canonicalize(text).decode("utf-8") == \
        "return 301 https://$host$request_uri;\n"


def test_braced_variable_preserved():
    text = "set $x ${name};\n"
    assert ngx.canonicalize(text).decode("utf-8") == "set $x ${name};\n"


# --- Empty blocks preserved (spec §5) ----------------------------------------

def test_empty_block_preserved():
    text = "location /x { }\n"
    assert ngx.canonicalize(text).decode("utf-8") == "location /x {\n}\n"


# --- Case preserved (spec §6) -------------------------------------------------

def test_case_preserved_no_folding():
    text = "HTTP {}\n"
    assert ngx.canonicalize(text).decode("utf-8") == "HTTP {\n}\n"


# --- Comments and blank lines dropped ----------------------------------------

def test_comments_and_blank_lines_dropped():
    text = "# comment\n\nlisten 80;\n# another\n\n"
    assert ngx.canonicalize(text).decode("utf-8") == "listen 80;\n"


# --- Unbalanced braces fail closed -------------------------------------------

def test_unbalanced_close_raises():
    with pytest.raises(CanonError):
        ngx.canonicalize("}\n")


def test_unterminated_block_raises():
    with pytest.raises(CanonError):
        ngx.canonicalize("http {\n  server {\n")


def test_unterminated_quote_raises():
    with pytest.raises(CanonError):
        ngx.canonicalize('add_header X "never closed;\n')


# --- detect() ----------------------------------------------------------------

def test_detect_nginx_conf():
    assert ngx.detect("server {\n  listen 80;\n}\n")


def test_detect_false_for_yaml():
    assert not ngx.detect("apiVersion: v1\nkind: Pod\n")


def test_detect_false_for_plain_text():
    assert not ngx.detect("hello world\n")


def test_detect_false_for_python_source():
    # Python `if`/`return` end in `:` or a bare word, never `;`/`{`.
    assert not ngx.detect("if x:\n    return foo\n")
    assert not ngx.detect("def server():\n    return 301\n")


# --- Empty input --------------------------------------------------------------

def test_empty_input():
    assert ngx.canonicalize("") == b""
    assert ngx.canonicalize("# only a comment\n") == b""
