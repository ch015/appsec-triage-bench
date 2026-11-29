"""Internal data model (DESIGN §5.1) and JSON Schema validation of artefacts."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from functools import cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator

LEVELS = ("none", "note", "warning", "error")
DECISIONS = ("keep", "suppress", "review")
LABELS = ("TP", "FP", "incidental", "out-of-scope")
SCORED_LABELS = ("TP", "FP")


@dataclass
class Finding:
    """One SAST result, normalised from SARIF 2.1.0 ``result`` (§3.27).

    v0.1 covers SAST only; the SCA fields of DESIGN §5.1 arrive with v0.3.
    """

    finding_id: str
    tool: str
    tool_version: str | None
    run_index: int
    result_index: int
    tier: str
    rule_id: str | None
    rule_name: str | None
    cwe: list[int]
    kind: str
    level: str
    level_source: str
    rank: float | None
    uri: str | None
    uri_base_id: str | None
    start_line: int | None
    end_line: int | None
    start_col: int | None
    snippet_sha256: str | None
    logical_location: str | None
    flow_length: int
    message: str | None
    fingerprints: dict[str, str] = field(default_factory=dict)
    partial_fingerprints: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@cache
def _schema(name: str) -> dict[str, Any]:
    text = resources.files("appsec_triage_bench.schemas").joinpath(name).read_text("utf-8")
    return json.loads(text)


def schema_errors(obj: Any, schema_name: str) -> list[str]:
    validator = Draft202012Validator(_schema(schema_name))
    return sorted(
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in validator.iter_errors(obj)
    )


def require_valid(obj: Any, schema_name: str) -> None:
    errors = schema_errors(obj, schema_name)
    if errors:
        raise ValueError(f"{schema_name}: " + "; ".join(errors[:5]))
