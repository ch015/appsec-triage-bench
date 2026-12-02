"""A small Python lexer with the same token kinds as ``javalex``.

Enough for line-preserving sanitisation and clue detection of BenchmarkPython test
cases: ``#`` comments, string literals with any prefix (r, b, u, f and combinations),
single- and triple-quoted, with escapes. An f-string is one string token (expressions
inside are not lexed). It is not a full Python tokenizer.
"""

from __future__ import annotations

import re

from .javalex import Token

_PREFIX = re.compile(r"(?i)(?:rb|br|fr|rf|r|b|u|f)?(?=['\"])")
_IDENT = re.compile(r"[^\W\d]\w*")
_NUMBER = re.compile(r"\d[\w.]*")


def _string_end(src: str, i: int) -> int:
    """End index of the string literal starting at ``i`` (prefix included).

    f-strings: replacement fields ``{...}`` may hold nested strings, which in Python 3.12
    may reuse the outer quote (PEP 701), so fields are scanned recursively."""
    n = len(src)
    m = _PREFIX.match(src, i)
    prefix = m.group(0).lower()
    fmt = "f" in prefix  # raw or not, a backslash keeps the next quote in the string
    q_at = m.end()
    quote = src[q_at]
    triple = src.startswith(quote * 3, q_at)
    delim = quote * 3 if triple else quote
    j = q_at + len(delim)
    depth = 0
    while j < n:
        ch = src[j]
        if depth == 0:
            if ch == "\\":
                j += 2
                continue
            if src.startswith(delim, j):
                return j + len(delim)
            if not triple and ch == "\n":
                return j  # unterminated single-quoted string: stop at end of line
            if fmt and ch == "{":
                if src.startswith("{{", j):
                    j += 2
                    continue
                depth = 1
            j += 1
            continue
        # inside a replacement field
        if ch in "'\"" or (ch.isalpha() and _PREFIX.match(src, j)
                           and (j == 0 or not (src[j - 1].isalnum() or src[j - 1] == "_"))):
            j = _string_end(src, j)
            continue
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        j += 1
    return n


def tokenize(src: str) -> list[Token]:
    tokens: list[Token] = []
    i, n, line = 0, len(src), 1

    def emit(kind: str, j: int) -> None:
        nonlocal i, line
        text = src[i:j]
        tokens.append(Token(kind, text, i, line))
        line += text.count("\n")
        i = j

    while i < n:
        c = src[i]
        if c == "#":
            j = src.find("\n", i)
            emit("comment", n if j < 0 else j)
            continue
        m = _PREFIX.match(src, i) if (c in "'\"" or c.isalpha()) else None
        if m is not None:
            emit("string", _string_end(src, i))
            continue
        if c.isspace():
            j = i
            while j < n and src[j].isspace():
                j += 1
            emit("ws", j)
        elif (m := _IDENT.match(src, i)) is not None:
            emit("ident", m.end())
        elif c.isdigit():
            emit("number", _NUMBER.match(src, i).end())
        else:
            emit("other", i + 1)
    return tokens


def _blank(text: str) -> str:
    return "".join(ch if ch == "\n" else " " for ch in text)


def blank_comments(src: str) -> str:
    """Comments → spaces, and docstrings (a triple-quoted string that starts a line)
    → quotes kept, body blanked. Lines and columns are preserved."""
    out = []
    at_line_start = True
    for tok in tokenize(src):
        if tok.kind == "comment":
            out.append(_blank(tok.text))
            continue
        if tok.kind == "string" and at_line_start:
            body = tok.text
            m = _PREFIX.match(body)
            q = body[m.end():m.end() + 3] if m else ""
            if q in ('"""', "'''") and body.endswith(q) and len(body) >= m.end() + 6:
                head = body[:m.end() + 3]
                out.append(head + _blank(body[len(head):-3]) + q)
                at_line_start = False
                continue
        out.append(tok.text)
        if tok.kind == "ws":
            if "\n" in tok.text:
                at_line_start = True
        else:
            at_line_start = False
    return "".join(out)


def string_value(tok: Token) -> str:
    m = _PREFIX.match(tok.text)
    body = tok.text[m.end():] if m else tok.text
    for q in ('"""', "'''", '"', "'"):
        if body.startswith(q) and body.endswith(q) and len(body) >= 2 * len(q):
            return body[len(q):-len(q)]
    return body
