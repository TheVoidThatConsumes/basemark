"""Dockerfile canonicalizer verification against spec v1.0.

The normative spec (gossamer-suite/specs/dockerfile-canonical-form.md) defines
a reference example whose canonical output is reproduced exactly here, plus
the structural rules (§1-§8) exercised as individual behaviours.
"""

from __future__ import annotations

import pytest

from basemark.canon import dockerfile as df
from basemark.canon import CanonError

# --- Spec reference example -------------------------------------------------

SPEC_INPUT = """# syntax=docker/dockerfile:1
from python:3.12-slim as base
RUN apt-get update \\
    && apt-get install -y curl
COPY . /app
CMD ["python", "/app/main.py"]
"""

SPEC_CANONICAL = (
    "FROM python:3.12-slim AS base\n"
    "RUN apt-get update && apt-get install -y curl\n"
    "COPY . /app\n"
    'CMD ["python", "/app/main.py"]\n'
)


def test_spec_reference_example():
    assert df.canonicalize(SPEC_INPUT).decode("utf-8") == SPEC_CANONICAL


# --- Instruction order preserved (spec §1) -----------------------------------

def test_instruction_order_preserved():
    text = "RUN a\nCOPY b\nRUN c\n"
    assert df.canonicalize(text).decode("utf-8") == "RUN a\nCOPY b\nRUN c\n"


# --- Keywords uppercased (spec §2) -------------------------------------------

def test_keywords_uppercased():
    text = "from a\nRuN b\nCopy c\n"
    assert df.canonicalize(text).decode("utf-8") == "FROM a\nRUN b\nCOPY c\n"


# --- Whitespace collapse, continuations joined (spec §3) ---------------------

def test_whitespace_collapsed_and_continuations_joined():
    text = "RUN  a   b\nRUN c \\\n    d\n"
    assert df.canonicalize(text).decode("utf-8") == "RUN a b\nRUN c d\n"


# --- JSON exec form kept distinct, re-serialized (spec §5) -------------------

def test_json_exec_form_normalized():
    assert df.canonicalize('CMD [ "python", "/app/main.py" ]').decode("utf-8") \
        == 'CMD ["python", "/app/main.py"]\n'


def test_shell_form_with_brackets_preserved():
    # A JSON parse failure means shell form: preserved verbatim, not rewritten.
    assert df.canonicalize("RUN [ -f /etc/passwd ]").decode("utf-8") \
        == "RUN [ -f /etc/passwd ]\n"


# --- FROM alias: AS uppercased, stage name preserved (spec §6) ---------------

def test_from_alias_uppercased_stage_preserved():
    assert df.canonicalize("from x as build").decode("utf-8") == "FROM x AS build\n"


def test_from_alias_stage_name_case_preserved():
    # Pathological: `as as` -> first `as` is the keyword, second is the name.
    assert df.canonicalize("FROM x as As").decode("utf-8") == "FROM x AS As\n"


# --- Trailing comments dropped (spec §7) -------------------------------------

def test_trailing_comment_dropped():
    assert df.canonicalize("RUN echo hi # not an argument").decode("utf-8") \
        == "RUN echo hi\n"


def test_hash_inside_word_is_not_a_comment():
    assert df.canonicalize("RUN echo hi#there").decode("utf-8") == "RUN echo hi#there\n"


# --- Comments, blank lines, parser directives dropped ------------------------

def test_comments_and_blanks_dropped():
    text = "# a comment\n\nRUN a\n\n# another\nRUN b\n"
    assert df.canonicalize(text).decode("utf-8") == "RUN a\nRUN b\n"


def test_parser_directives_dropped():
    text = "# syntax=docker/dockerfile:1\n# escape=`\nFROM a\n"
    # escape directive is honoured (no \\ continuation semantics change here),
    # but the directives themselves never appear in the canonical form.
    assert df.canonicalize(text).decode("utf-8") == "FROM a\n"


# --- Escape directive honoured -----------------------------------------------

def test_escape_directive_alternate_backtick():
    text = "# escape=`\nRUN a `\n  b\n"
    assert df.canonicalize(text).decode("utf-8") == "RUN a b\n"


def test_escaped_escape_does_not_continue():
    # Even number of trailing backslashes: no continuation. The two lines stay
    # separate instructions and the backslashes are preserved as argument text
    # (the canonical form only joins continuations, never collapses args).
    assert df.canonicalize("RUN a \\\\\nRUN b\n").decode("utf-8") == "RUN a \\\\\nRUN b\n"


# --- Heredocs ----------------------------------------------------------------

def test_heredoc_body_verbatim():
    text = "RUN <<EOF\nfrom evil/image\nsecond line\nEOF\n"
    assert df.canonicalize(text).decode("utf-8") == (
        "RUN <<EOF\n"  # heredoc marker stays an argument (shell redirection)
        "from evil/image\n"
        "second line\n"
        "EOF\n"
    )


def test_unterminated_heredoc_raises():
    with pytest.raises(CanonError):
        df.canonicalize("RUN <<EOF\nbody\n")


def test_heredoc_terminator_trailing_whitespace():
    # BuildKit tolerates trailing blanks after the terminator name.
    text = "RUN <<EOF\nbody\nEOF   \n"
    assert df.canonicalize(text).decode("utf-8") == (
        "RUN <<EOF\nbody\nEOF\n"
    )


# --- detect() -----------------------------------------------------------------

def test_detect_from():
    assert df.detect("FROM python:3.12\n")


def test_detect_arg():
    assert df.detect("# comment\nARG VERSION=1\n")


def test_detect_false_for_plain_text():
    assert not df.detect("hello world\n")


def test_detect_false_for_json():
    assert not df.detect('{"key": "value"}')


# --- Empty input --------------------------------------------------------------

def test_empty_input():
    assert df.canonicalize("") == b""
    assert df.canonicalize("# only a comment\n") == b""
