"""OWASP-Benchmark-style ground truth (DESIGN §5.3).

The expected-results CSV has one row per test case: name, category, real
vulnerability (true/false), CWE. A finding is matched to a test case through the
file it points at; the CSV has no line numbers, so any line in the file counts.

Labels:
* ``TP`` / ``FP``: the finding's CWE matches the category → the CSV truth value.
* ``incidental``: in a test-case file but reporting another CWE (or no CWE).
  Excluded from default scoring and reported separately.
* ``out-of-scope``: not in a test-case file (helpers, framework code).
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ..cwe import CategoryMap, CweGraph
from ..model import Finding


@dataclass(frozen=True)
class BenchCase:
    name: str
    category: str
    real: bool
    cwe: int


def read_expected_results(path: str | Path) -> dict[str, BenchCase]:
    cases: dict[str, BenchCase] = {}
    with Path(path).open(encoding="utf-8", newline="") as fh:
        for row in csv.reader(fh):
            if not row or row[0].lstrip().startswith("#"):
                continue
            name, category, real, cwe = (c.strip() for c in row[:4])
            if real not in ("true", "false"):
                raise ValueError(f"{path}: bad truth value {real!r} for {name}")
            if name in cases:
                raise ValueError(f"{path}: duplicate test case {name}")
            cases[name] = BenchCase(name, category, real == "true", int(cwe))
    return cases


def test_case_of(uri: str | None, pattern: re.Pattern[str],
                 alias: dict[str, str] | None = None) -> str | None:
    """Map a result URI to a test-case name via its file stem (or a sanitised alias)."""
    if not uri:
        return None
    stem = PurePosixPath(uri.split("?")[0].split("#")[0]).stem
    stem = (alias or {}).get(stem, stem)
    return stem if pattern.fullmatch(stem) else None


def label_findings(findings: list[Finding], cases: dict[str, BenchCase],
                   test_name_pattern: str, cwe_map: CategoryMap,
                   graph: CweGraph | None = None,
                   alias: dict[str, str] | None = None) -> list[dict]:
    pattern = re.compile(test_name_pattern)
    labels = []
    for f in findings:
        row = {"finding_id": f.finding_id, "test_case": None, "category": None,
               "expected_cwe": None, "strength": "strong"}
        name = test_case_of(f.uri, pattern, alias)
        if f.kind != "fail":
            row.update(label="out-of-scope", reason="kind-not-fail")
        elif name is None:
            row.update(label="out-of-scope", reason="not-a-test-case")
        elif name not in cases:
            row.update(label="out-of-scope", reason="unknown-test-case", test_case=name)
        else:
            case = cases[name]
            row.update(test_case=name, category=case.category, expected_cwe=case.cwe)
            if not f.cwe:
                row.update(label="incidental", reason="no-cwe")
            elif cwe_map.matches(case.category, f.cwe, graph):
                row.update(label="TP" if case.real else "FP", reason="cwe-match")
            else:
                row.update(label="incidental", reason="cwe-mismatch")
        labels.append(row)
    return labels
