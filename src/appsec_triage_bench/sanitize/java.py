"""Line-preserving clue removal for Java and Python test cases (DESIGN §5.6) and clue
detection. The language comes from the sanitising spec (``language:``, default java).

What v0.1 does:
* blanks every comment (characters → spaces, newlines kept: lines and columns stay),
* replaces test-case names with opaque IDs of the **same length** (also in file names),
* applies regex rules from ``specs/sanitize/*.yaml`` to code outside comments; rules with
  ``where: string`` touch only string literals, optionally only literals matching
  ``string_match``, and never literals matching ``protected_strings``,
* checks that every output file has exactly as many lines as its input,
* reports every string literal a string rule changed, for human review,
* runs clue detection on the result.

Lines are always preserved. Columns are preserved for comments and test names; other
substitutions (servlet paths, package names, diagnostic words) may shift columns on
their own line, so ``startColumn`` from a scan of the sanitised tree is not an original
column.

Opaque IDs are keyed by a **secret salt** (``<data_dir>/secrets/sanitize-salt``, never
committed), so a method that sees sanitised code cannot map an ID back to a test-case
name and from there to the public expected-results CSV. Only the scorer keeps the alias.

What it does not do yet: compile the sanitised tree or compare tool results before
and after sanitisation (needs a JDK, Maven and the scanner).
"""

from __future__ import annotations

import os
import re
import secrets
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from string import Template
from typing import Any

from ..util import sha256_text
from . import javalex, pylex

LEXERS = {"java": javalex, "python": pylex}
EXTENSIONS = {"java": ".java", "python": ".py"}


def lexer(language: str):
    if language not in LEXERS:
        raise ValueError(f"no sanitiser lexer for language {language!r}; "
                         f"supported: {sorted(LEXERS)}")
    return LEXERS[language]

SALT_ENV = "ATB_SANITIZE_SALT"
MIN_DIGITS = 8


def load_or_create_salt(data_dir: str | Path) -> tuple[str, str]:
    """Return (salt, source). The salt never goes into results or manifests, only its hash."""
    env = os.environ.get(SALT_ENV)
    if env:
        if len(env) < 32:
            raise ValueError(f"{SALT_ENV} must be at least 32 characters")
        return env, "env"
    path = Path(data_dir) / "secrets" / "sanitize-salt"
    if path.is_file():
        return path.read_text(encoding="utf-8").strip(), "file"
    path.parent.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(salt + "\n")
    return salt, "created"


@dataclass
class SanitizeSpec:
    id: str
    test_name_pattern: str
    test_name_prefix: str
    opaque_prefix: str
    salt: str
    rules: list[dict[str, Any]]
    protected_strings: list[str]
    strict: list[dict[str, Any]]
    advisory: list[dict[str, Any]]
    sha256: str
    language: str = "java"

    @classmethod
    def load(cls, path: str | Path, *, test_name_pattern: str, test_name_prefix: str,
             categories: list[str], salt: str) -> SanitizeSpec:
        raw = Path(path).read_text(encoding="utf-8")
        import yaml  # local import keeps module import light

        opaque_prefix = yaml.safe_load(raw)["opaque_ids"]["prefix"]
        text = Template(raw).safe_substitute(
            test_name_pattern=test_name_pattern,
            test_name_prefix=re.escape(test_name_prefix),
            opaque_prefix=opaque_prefix,
            categories="|".join(sorted(re.escape(c) for c in categories)),
        )
        spec = yaml.safe_load(text)
        if "salt" in spec.get("opaque_ids", {}):
            raise ValueError("opaque_ids.salt must not be in a spec file (it would be public)")
        for rule in spec.get("rules", []):
            if "\n" in rule["replacement"]:
                raise ValueError(f"rule {rule['name']}: replacement must not contain newlines")
        if test_name_prefix and test_name_prefix in opaque_prefix:
            raise ValueError("opaque prefix must not contain the test-name prefix")
        return cls(
            id=spec["id"], test_name_pattern=test_name_pattern,
            test_name_prefix=test_name_prefix, opaque_prefix=opaque_prefix, salt=salt,
            rules=spec.get("rules", []), protected_strings=spec.get("protected_strings", []),
            strict=spec["clues"]["strict"], advisory=spec["clues"].get("advisory", []),
            sha256=sha256_text(raw), language=spec.get("language", "java"),
        )

    def id_regex(self) -> re.Pattern[str]:
        return re.compile(rf"\b{re.escape(self.opaque_prefix)}\d{{{MIN_DIGITS},}}\b")


def opaque_id(name: str, prefix: str, salt: str) -> str:
    """Salted, decimal-only ID with the same length as ``name`` (keeps columns).

    Decimal digits only, so the ID itself cannot spell a clue word (hex can spell "bad").
    """
    digits = max(len(name) - len(prefix), MIN_DIGITS)
    value = int(sha256_text(salt + ":" + name), 16) % 10**digits
    return f"{prefix}{value:0{digits}d}"


def mask_ids(text: str, spec: SanitizeSpec) -> str:
    """Replace every opaque ID with one fixed token, so nothing downstream depends on the salt."""
    return spec.id_regex().sub(spec.opaque_prefix + "ID", text)


@dataclass
class SanitizeResult:
    alias: dict[str, str]  # opaque id → original test-case name (scorer side only)
    files: dict[str, str]  # original name → sanitised relative path
    rule_hits: dict[str, int]
    clues: dict[str, Any]
    changed_strings: dict[str, int] = field(default_factory=dict)
    line_mismatches: list[str] = field(default_factory=list)


def _apply_string_rules(out: str, rules: list[dict[str, Any]],
                        protected: list[re.Pattern[str]], hits: Counter[str],
                        changed: Counter[str], spec: SanitizeSpec) -> str:
    """Apply every ``where: string`` rule to each string literal in one pass.

    A literal is recorded once in ``changed`` (original text, opaque IDs masked)."""
    compiled = [(r, re.compile(r["pattern"]),
                 re.compile(r["string_match"]) if r.get("string_match") else None)
                for r in rules]
    parts = []
    for tok in lexer(spec.language).tokenize(out):
        if tok.kind != "string" or any(p.search(tok.text) for p in protected):
            parts.append(tok.text)
            continue
        text = tok.text
        for rule, rx, gate in compiled:
            if gate is not None and not gate.search(tok.text):
                continue
            text, k = rx.subn(rule["replacement"], text)
            hits[rule["name"]] += k
        if text != tok.text:
            changed[mask_ids(tok.text, spec)] += 1
        parts.append(text)
    return "".join(parts)


def sanitize_source(src: str, name_to_id: dict[str, str], spec: SanitizeSpec,
                    hits: Counter[str], changed: Counter[str] | None = None) -> str:
    """Comments → spaces, test names → opaque IDs, code rules, then string rules."""
    changed = Counter() if changed is None else changed
    out = lexer(spec.language).blank_comments(src)
    name_re = re.compile(spec.test_name_pattern)

    def repl_name(m: re.Match[str]) -> str:
        hits["opaque-test-name"] += 1
        return name_to_id.get(m.group(0), m.group(0))

    out = name_re.sub(repl_name, out)
    for rule in spec.rules:
        if rule.get("where") != "string":
            out, k = re.subn(rule["pattern"], rule["replacement"], out)
            hits[rule["name"]] += k
    string_rules = [r for r in spec.rules if r.get("where") == "string"]
    if string_rules:
        protected = [re.compile(p) for p in spec.protected_strings]
        out = _apply_string_rules(out, string_rules, protected, hits, changed, spec)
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
    lex = lexer(spec.language)
    tokens = lex.tokenize(src) if spec.advisory else []
    for rule in spec.advisory:
        rx = re.compile(rule["pattern"])
        where = set(rule.get("where", ["ident", "string"]))
        for tok in tokens:
            if tok.kind not in where:
                continue
            body = lex.string_value(tok) if tok.kind == "string" else tok.text
            for m in rx.finditer(body):
                found.setdefault(rule["name"], []).append((tok.line, m.group(0)))
    return found


def sanitize_cases(case_files: dict[str, Path], out_dir: Path, spec: SanitizeSpec
                   ) -> SanitizeResult:
    """Sanitise {test-case name: source path} into ``out_dir/cases/<opaque><ext>``."""
    name_to_id = {n: opaque_id(n, spec.opaque_prefix, spec.salt) for n in case_files}
    if len(set(name_to_id.values())) != len(name_to_id):
        raise ValueError("opaque ID collision; regenerate the salt")
    name_re = re.compile(spec.test_name_pattern)
    if any(name_re.search(v) for v in name_to_id.values()):
        raise ValueError("test_name_pattern matches the opaque IDs; change opaque_ids.prefix")
    hits: Counter[str] = Counter()
    changed: Counter[str] = Counter()
    strict_counts: Counter[str] = Counter()
    advisory_counts: Counter[str] = Counter()
    strict_examples: list[dict[str, Any]] = []
    mismatches: list[str] = []
    files: dict[str, str] = {}
    strict_rule_names = {r["name"] for r in spec.strict}
    (out_dir / "cases").mkdir(parents=True, exist_ok=True)
    for name in sorted(case_files):
        src = case_files[name].read_text(encoding="utf-8")
        clean = sanitize_source(src, name_to_id, spec, hits, changed)
        if clean.count("\n") != src.count("\n"):
            mismatches.append(name)
        rel = f"cases/{name_to_id[name]}{EXTENSIONS[spec.language]}"
        (out_dir / rel).write_text(clean, encoding="utf-8")
        files[name] = rel
        for rule, matches in detect_clues(clean, spec).items():
            bucket = strict_counts if rule in strict_rule_names else advisory_counts
            bucket[rule] += len(matches)
            if bucket is strict_counts and len(strict_examples) < 20:
                strict_examples.append({"test_case": name, "rule": rule,
                                        "line": matches[0][0]})
    clues = {
        "strict_total": sum(strict_counts.values()),
        "strict": dict(sorted(strict_counts.items())),
        "strict_examples": strict_examples,
        "advisory_total": sum(advisory_counts.values()),
        "advisory": dict(sorted(advisory_counts.items())),
    }
    return SanitizeResult(
        alias={v: k for k, v in name_to_id.items()}, files=files,
        rule_hits=dict(sorted(hits.items())), clues=clues,
        changed_strings=dict(sorted(changed.items())), line_mismatches=mismatches,
    )
