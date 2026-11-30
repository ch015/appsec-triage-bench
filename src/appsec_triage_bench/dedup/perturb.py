"""Constructive perturbations for T1 ground truth (DESIGN §5.2).

Two kinds of derived trees are made from a dataset's test-case files, each with a JSON
record that is the ground truth:

* **temporal** (§5.2b): a "revision" of every case, made by one perturbation chosen per
  case from a seeded hash. The record maps each old line to its new line (or marks the
  case removed, or marks appended lines as new code).
* **composite** (§5.2a): two cases of the same category merged into one file; the
  second becomes a non-public class appended after the first. The record says which
  line range belongs to which original case, so "same file + same CWE" is *not* the
  answer and location/CWE heuristics can over-merge.

T1 works on the dataset's original files (not the sanitised view): no T1 method reads
code beyond the flagged line, and results stay portable across installations because no
secret-salted name is involved.

Perturbation catalogue (expected states from §5.2b):

| op | state of existing findings | lines |
|---|---|---|
| insert-lines | matched | lines after the class header move down by 3 |
| reorder-methods | matched | the first two class-level methods swap places |
| reformat | matched | indentation changes, line numbers stay |
| unrelated-code | matched | a private method is added before the final brace |
| rename-local | matched | a local identifier is renamed (columns move) |
| remove-file | absent | the case file is gone |
| add-vulnerability | matched, plus new | another case of the same category is appended |
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..sanitize.javalex import tokenize
from ..util import stable_hash_int

OPS = ("insert-lines", "reorder-methods", "reformat", "unrelated-code", "rename-local",
       "remove-file", "add-vulnerability")
INSERTED = ["    private static final long ATB_PAD_A = 1L;",
            "    private static final long ATB_PAD_B = 2L;",
            "    private static final long ATB_PAD_C = 3L;"]


@dataclass
class Revised:
    text: str | None  # None = file removed
    line_map: dict[int, int]  # old line -> new line (only lines that exist in both)
    new_ranges: list[tuple[int, int, str]]  # (start, end, source case) of appended code
    op: str


def _lines(text: str) -> list[str]:
    return text.split("\n")


def _class_open_line(lines: list[str], public_only: bool = True) -> int | None:
    rx = re.compile(r"^\s*public\s+class\s+\w+" if public_only else r"^\s*(public\s+)?class\s+\w+")
    for i, line in enumerate(lines):
        if rx.search(line):
            # the line with the opening brace (same or next line)
            for j in range(i, min(i + 3, len(lines))):
                if "{" in lines[j]:
                    return j
    return None


def _last_brace_line(lines: list[str]) -> int:
    for i in range(len(lines) - 1, -1, -1):
        if lines[i].strip() == "}":
            return i
    raise ValueError("no closing brace")


def method_blocks(text: str) -> list[tuple[int, int]]:
    """0-based inclusive line ranges of class-level members that have a body ``{...}``
    and a parameter list (methods/constructors), including preceding annotation lines."""
    depth = 0
    blocks: list[tuple[int, int]] = []
    start_tok_line = None
    header_has_paren = False
    line_start_of_member = None
    for tok in tokenize(text):
        if tok.kind in ("comment", "string", "char", "ws"):
            continue
        if depth == 1 and line_start_of_member is None:
            line_start_of_member = tok.line - 1
            header_has_paren = False
        if depth == 1 and tok.text == "(":
            header_has_paren = True
        if tok.text == "{":
            if depth == 1:
                start_tok_line = line_start_of_member
            depth += 1
        elif tok.text == "}":
            depth -= 1
            if depth == 1 and start_tok_line is not None:
                if header_has_paren:
                    end = tok.line - 1 + tok.text.count("\n")
                    blocks.append((start_tok_line, end))
                start_tok_line = None
                line_start_of_member = None
        elif tok.text == ";" and depth == 1:
            line_start_of_member = None
    return blocks


def revise(name: str, text: str, op: str, donor: tuple[str, str] | None = None) -> Revised:
    lines = _lines(text)
    n = len(lines)
    ident = {i + 1: i + 1 for i in range(n)}
    if op == "remove-file":
        return Revised(None, {}, [], op)
    if op == "insert-lines":
        at = _class_open_line(lines)
        if at is None:
            return Revised(text, ident, [], "none")
        new = lines[:at + 1] + INSERTED + lines[at + 1:]
        lm = {i + 1: (i + 1 if i <= at else i + 1 + len(INSERTED)) for i in range(n)}
        return Revised("\n".join(new), lm, [], op)
    if op == "reformat":
        new = [re.sub(r"^((?:    )+)", lambda m: "  " * (len(m.group(1)) // 4), line)
               for line in lines]
        return Revised("\n".join(new), ident, [], op)
    if op == "unrelated-code":
        last = _last_brace_line(lines)
        extra = ["", "    private int atbUnrelated(int x) {", "        return x * 2 + 1;", "    }"]
        new = lines[:last] + extra + lines[last:]
        lm = {i + 1: (i + 1 if i < last else i + 1 + len(extra)) for i in range(n)}
        return Revised("\n".join(new), lm, [], op)
    if op == "rename-local":
        target = next((t for t in ("bar", "param", "value") if re.search(rf"\b{t}\b", text)), None)
        if target is None:
            return Revised(text, ident, [], "none")
        parts = []
        for tok in tokenize(text):
            parts.append(tok.text + "Renamed" if tok.kind == "ident" and tok.text == target
                         else tok.text)
        return Revised("".join(parts), ident, [], op)
    if op == "reorder-methods":
        blocks = method_blocks(text)
        if len(blocks) < 2:
            return Revised(text, ident, [], "none")
        (a0, a1), (b0, b1) = blocks[0], blocks[1]
        new_order = (list(range(0, a0)) + list(range(b0, b1 + 1)) + list(range(a1 + 1, b0))
                     + list(range(a0, a1 + 1)) + list(range(b1 + 1, n)))
        new = [lines[i] for i in new_order]
        lm = {old + 1: pos + 1 for pos, old in enumerate(new_order)}
        return Revised("\n".join(new), lm, [], op)
    if op == "add-vulnerability":
        if donor is None:
            return Revised(text, ident, [], "none")
        appended = donor_class(*donor)
        last_nonempty = len(lines)
        while last_nonempty > 0 and lines[last_nonempty - 1] == "":
            last_nonempty -= 1
        new = lines[:last_nonempty] + [""] + appended + lines[last_nonempty:]
        start = last_nonempty + 2
        return Revised("\n".join(new), ident,
                       [(start, start + len(appended) - 1, donor[0])], op)
    raise ValueError(f"unknown op {op}")


def donor_class(donor_name: str, donor_text: str) -> list[str]:
    """The donor case without package/import lines, as a non-public class."""
    out = []
    started = False
    for line in _lines(donor_text):
        if not started:
            if re.match(r"^\s*(package|import)\b", line) or not line.strip():
                continue
            if line.lstrip().startswith(("/*", "*", "//")):
                continue
            started = True
        out.append(line)
    text = "\n".join(out).rstrip("\n")
    text = re.sub(rf"\bpublic\s+class\s+{re.escape(donor_name)}\b",
                  f"class {donor_name}Composite", text, count=1)
    text = re.sub(rf"\b{re.escape(donor_name)}\b(?=\s*\()", f"{donor_name}Composite", text)
    return text.split("\n")


def temporal(cases: dict[str, str], categories: dict[str, str], seed: int
             ) -> tuple[dict[str, str], dict[str, Any]]:
    """Revision tree (name → text, removed files absent) and its record."""
    by_cat: dict[str, list[str]] = {}
    for n in sorted(cases):
        by_cat.setdefault(categories[n], []).append(n)
    out: dict[str, str] = {}
    record: dict[str, Any] = {"kind": "temporal", "seed": seed, "cases": {}}
    for n in sorted(cases):
        op = OPS[stable_hash_int(seed, "op", n) % len(OPS)]
        donor = None
        if op == "add-vulnerability":
            pool = [m for m in by_cat[categories[n]] if m != n]
            if pool:
                d = pool[stable_hash_int(seed, "donor", n) % len(pool)]
                donor = (d, cases[d])
        rev = revise(n, cases[n], op, donor)
        if rev.text is not None:
            out[n] = rev.text
        record["cases"][n] = {"op": rev.op, "removed": rev.text is None,
                              "line_map": {str(k): v for k, v in rev.line_map.items()
                                           if k != v},
                              "new_ranges": [list(r) for r in rev.new_ranges]}
    return out, record


def composite(cases: dict[str, str], categories: dict[str, str], seed: int
              ) -> tuple[dict[str, str], dict[str, Any]]:
    """Pairs of same-category cases merged into the first case's file."""
    by_cat: dict[str, list[str]] = {}
    for n in sorted(cases):
        by_cat.setdefault(categories[n], []).append(n)
    out: dict[str, str] = {}
    record: dict[str, Any] = {"kind": "composite", "seed": seed, "files": {}}
    for cat in sorted(by_cat):
        names = sorted(by_cat[cat], key=lambda m: (stable_hash_int(seed, "pair", m), m))
        for i in range(0, len(names) - 1, 2):
            a, b = names[i], names[i + 1]
            rev = revise(a, cases[a], "add-vulnerability", (b, cases[b]))
            out[a] = rev.text
            n_a = len(_lines(cases[a]))
            (s, e, _), = rev.new_ranges
            record["files"][a] = {"parts": [[1, n_a, a, 0], [s, e, b, s - _first_body_line(
                cases[b], b)]], "category": cat}
    return out, record


def _first_body_line(donor_text: str, donor_name: str) -> int:
    """1-based line in the donor file where the appended text starts (for offsets)."""
    for i, line in enumerate(_lines(donor_text)):
        if not line.strip() or re.match(r"^\s*(package|import)\b", line):
            continue
        if line.lstrip().startswith(("/*", "*", "//")):
            continue
        return i + 1
    return 1


def write_tree(files: dict[str, str], root: Path, rel_dir: str) -> None:
    target = root / rel_dir
    target.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (target / f"{name}.java").write_text(text, encoding="utf-8")
