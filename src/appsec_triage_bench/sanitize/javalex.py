"""A small Java lexer: enough to separate comments, string/char literals and identifiers.

It is not a full Java parser. It handles ``//`` and ``/* */`` comments, string
literals with escapes, char literals and text blocks (``\"\"\"``), which is what
line-preserving sanitisation and clue detection need.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Token:
    kind: str  # comment | string | char | ident | number | ws | other
    text: str
    start: int
    line: int  # 1-based line of the first character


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
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            emit("comment", n if j < 0 else j)
        elif c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            emit("comment", n if j < 0 else j + 2)
        elif src.startswith('"""', i):
            j = i + 3
            while j < n and not src.startswith('"""', j):
                j += 2 if src[j] == "\\" else 1
            emit("string", min(n, j + 3))
        elif c == '"' or c == "'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            emit("string" if c == '"' else "char", min(n, j + 1))
        elif c.isspace():
            j = i
            while j < n and src[j].isspace():
                j += 1
            emit("ws", j)
        elif c.isalpha() or c in "_$":
            j = i
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            emit("ident", j)
        elif c.isdigit():
            j = i
            while j < n and (src[j].isalnum() or src[j] in "._"):
                j += 1
            emit("number", j)
        else:
            emit("other", i + 1)
    return tokens


def blank_comments(src: str) -> str:
    """Replace every comment character except newlines with a space (keeps lines and columns)."""
    out = []
    for tok in tokenize(src):
        if tok.kind == "comment":
            out.append("".join(ch if ch == "\n" else " " for ch in tok.text))
        else:
            out.append(tok.text)
    return "".join(out)


def string_value(tok: Token) -> str:
    """Literal body without quotes (escapes left as written)."""
    if tok.text.startswith('"""'):
        return tok.text[3:-3]
    return tok.text[1:-1]
