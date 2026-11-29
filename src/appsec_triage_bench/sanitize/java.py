"""Line-preserving clue removal for Java test cases (DESIGN §5.6) and clue detection.

What v0.1 does:
* blanks every comment (characters → spaces, newlines kept, so lines and columns stay),
* replaces test-case names with opaque IDs (also in file names),
* applies regex rules from ``specs/sanitize/*.yaml`` to code outside comments,
* checks that every output file has exactly as many lines as its input,
* runs clue detection on the result.

What it does not do yet: compile the sanitised tree or compare tool results before
and after sanitisation (needs a JDK, Maven and the scanner; see README "v0.1 limits").
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from string import Template
from typing import Any

from ..util import sha256_text
from .javalex import blank_comments, string_value, tokenize


@dataclass
class SanitizeSpec:
    id: str
    test_name_pattern: str
    opaque_prefix: str
    opaque_salt: str
    rules: list[dict[str, Any]]
    strict: list[dict[str, Any]]
    advisory: list[dict[str, Any]]
    sha256: str

    @classmethod
    def load(cls, path: str | Path, *, test_name_pattern: str,
             categories: list[str]) -> SanitizeSpec:
        raw = Path(path).read_text(encoding="utf-8")
        text = Template(raw).safe_substitute(
            test_name_pattern=test_name_pattern,
            categories="|".join(sorted(re.escape(c) for c in categories)),
        )
        import yaml  # local import keeps module import light

        spec = yaml.safe_load(text)
        for rule in spec.get("rules", []):
            if "\n" in rule["replacement"]:
                raise ValueError(f"rule {rule['name']}: replacement must not contain newlines")
        return cls(
            id=spec["id"], test_name_pattern=test_name_pattern,
            opaque_prefix=spec["opaque_ids"]["prefix"], opaque_salt=spec["opaque_ids"]["salt"],
            rules=spec.get("rules", []), strict=spec["clues"]["strict"],
            advisory=spec["clues"].get("advisory", []), sha256=sha256_text(raw),
        )


def opaque_id(name: str, prefix: str, salt: str) -> str:
    """Decimal digits only, so the ID itself cannot spell a clue word (hex can spell "bad")."""
    return f"{prefix}{int(sha256_text(salt + ':' + name)[:16], 16) % 10**12:012d}"


@dataclass
class SanitizeResult:
    alias: dict[str, str]  # opaque id → original test-case name
    files: dict[str, str]  # original name → sanitised relative path
    rule_hits: dict[str, int]
    clues: dict[str, Any]
    line_mismatches: list[str] = field(default_factory=list)


def sanitize_source(src: str, name_to_id: dict[str, str], spec: SanitizeSpec,
                    hits: Counter[str]) -> str:
    out = blank_comments(src)
    name_re = re.compile(spec.test_name_pattern)

    def repl_name(m: re.Match[str]) -> str:
        hits["opaque-test-name"] += 1
        return name_to_id.get(m.group(0), m.group(0))

    out = name_re.sub(repl_name, out)
    for rule in spec.rules:
        if rule.get("where") == "string":
            # Only inside string literals (e.g. diagnostic messages); code is untouched.
            rx = re.compile(rule["pattern"])
            parts = []
            for tok in tokenize(out):
                if tok.kind == "string":
                    new, k = rx.subn(rule["replacement"], tok.text)
                    hits[rule["name"]] += k
                    parts.append(new)
                else:
                    parts.append(tok.text)
            out = "".join(parts)
        else:
            out, k = re.subn(rule["pattern"], rule["replacement"], out)
            hits[rule["name"]] += k
    return out


def detect_clues(src: str, spec: SanitizeSpec) -> dict[str, list[tuple[int, str]]]:
    """Return {rule name: [(line, match)]}. Strict rules scan all text; advisory rules
    scan only the token kinds listed in their ``where``."""
    found: dict[str, list[tuple[int, str]]] = {}
    for rule in spec.strict:
        rx = re.compile(rule["pattern"])
        for m in rx.finditer(src):
            line = src.count("\n", 0, m.start()) + 1
            found.setdefault(rule["name"], []).append((line, m.group(0)))
    tokens = tokenize(src) if spec.advisory else []
    for rule in spec.advisory:
        rx = re.compile(rule["pattern"])
        where = set(rule.get("where", ["ident", "string"]))
        for tok in tokens:
            if tok.kind not in where:
                continue
            body = string_value(tok) if tok.kind == "string" else tok.text
            for m in rx.finditer(body):
                found.setdefault(rule["name"], []).append((tok.line, m.group(0)))
    return found


def sanitize_cases(case_files: dict[str, Path], out_dir: Path, spec: SanitizeSpec
                   ) -> SanitizeResult:
    """Sanitise {test-case name: source path} into ``out_dir/cases/<opaque>.java``."""
    name_to_id = {n: opaque_id(n, spec.opaque_prefix, spec.opaque_salt) for n in case_files}
    if len(set(name_to_id.values())) != len(name_to_id):
        raise ValueError("opaque ID collision; change opaque_ids.salt")
    name_re = re.compile(spec.test_name_pattern)
    if any(name_re.search(v) for v in name_to_id.values()):
        raise ValueError("test_name_pattern matches the opaque IDs; change opaque_ids.prefix")
    hits: Counter[str] = Counter()
    strict_counts: Counter[str] = Counter()
    advisory_counts: Counter[str] = Counter()
    strict_examples: list[dict[str, Any]] = []
    mismatches: list[str] = []
    files: dict[str, str] = {}
    (out_dir / "cases").mkdir(parents=True, exist_ok=True)
    for name in sorted(case_files):
        src = case_files[name].read_text(encoding="utf-8")
        clean = sanitize_source(src, name_to_id, spec, hits)
        if clean.count("\n") != src.count("\n"):
            mismatches.append(name)
        rel = f"cases/{name_to_id[name]}.java"
        (out_dir / rel).write_text(clean, encoding="utf-8")
        files[name] = rel
        strict_rule_names = {r["name"] for r in spec.strict}
        for rule, matches in detect_clues(clean, spec).items():
            bucket = strict_counts if rule in strict_rule_names else advisory_counts
            bucket[rule] += len(matches)
            if bucket is strict_counts and len(strict_examples) < 20:
                strict_examples.append({"file": rel, "rule": rule, "line": matches[0][0]})
    clues = {
        "strict_total": sum(strict_counts.values()),
        "strict": dict(sorted(strict_counts.items())),
        "strict_examples": strict_examples,
        "advisory_total": sum(advisory_counts.values()),
        "advisory": dict(sorted(advisory_counts.items())),
    }
    return SanitizeResult(
        alias={v: k for k, v in name_to_id.items()}, files=files,
        rule_hits=dict(sorted(hits.items())), clues=clues, line_mismatches=mismatches,
    )
