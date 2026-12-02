"""SARIF 2.1.0 → Finding normalisation (DESIGN §5.1).

Implements the level/rank defaulting procedure of SARIF 2.1.0 Errata 01
§3.27.10 and §3.27.25. One interpretation note: the pseudo-code in §3.27.10
attaches its ``ELSE`` (use ``defaultConfiguration``) to the invocation-index
test, so a literal reading would skip the rule default whenever a result names
an invocation without an override. We follow the evident intent stated by the
comment in that pseudo-code: configuration override first, then the rule's
``defaultConfiguration``, then ``"warning"`` (``-1.0`` for rank).
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from jsonschema import Draft4Validator

from ..model import Finding
from ..util import read_json, sha256_text

_CWE_TAG = re.compile(r"(?i)(?:^|[^a-z0-9])cwe[-_/ :]?0*([1-9][0-9]*)(?![0-9])")

# result properties consumed by the normaliser; anything else is counted as conversion loss
_CONSUMED = {
    "ruleId", "ruleIndex", "rule", "kind", "level", "rank", "message", "locations",
    "codeFlows", "fingerprints", "partialFingerprints", "taxa", "provenance",
}


# Values some tools write where a fingerprint would go, without being one. Semgrep CE
# 1.186.0 writes {"matchBasedId/v1": "requires login"} on every result when not logged
# in (checked 2026-11-30). Treating it as a fingerprint would merge every finding.
PLACEHOLDER_FINGERPRINTS = frozenset({"requires login"})


def _real_fingerprints(fps: dict | None, dropped: Counter) -> dict[str, str]:
    out = {}
    for k, v in (fps or {}).items():
        if str(v).strip().lower() in PLACEHOLDER_FINGERPRINTS:
            dropped[k] += 1
        else:
            out[k] = v
    return out


class SarifError(ValueError):
    pass


def structural_errors(doc: Any) -> list[str]:
    """Minimal structural checks the normaliser relies on (always run)."""
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["log is not a JSON object"]
    if doc.get("version") != "2.1.0":
        errs.append(f"version must be '2.1.0', got {doc.get('version')!r}")
    runs = doc.get("runs")
    if not isinstance(runs, list):
        return errs + ["runs must be an array"]
    for i, run in enumerate(runs):
        driver = (run.get("tool") or {}).get("driver") if isinstance(run, dict) else None
        if not isinstance(driver, dict) or not driver.get("name"):
            errs.append(f"runs[{i}].tool.driver.name is required")
        results = run.get("results") if isinstance(run, dict) else None
        if results is not None and not isinstance(results, list):
            errs.append(f"runs[{i}].results must be an array or absent")
            continue
        for j, res in enumerate(results or []):
            msg = res.get("message") if isinstance(res, dict) else None
            if not isinstance(msg, dict) or not ("text" in msg or "id" in msg):
                errs.append(f"runs[{i}].results[{j}].message needs text or id")
    return errs


def schema_validation_errors(doc: Any, schema_path: str | Path) -> list[str]:
    """Validate against the official SARIF 2.1.0 JSON Schema (draft-04).

    The schema file is not redistributed with this repository; ``atb fetch
    specs/standards/sarif-2.1.0-schema.yaml`` downloads and checksums it.
    """
    validator = Draft4Validator(read_json(schema_path))
    return sorted(
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in validator.iter_errors(doc)
    )


def _rules(run: dict) -> list[dict]:
    return ((run.get("tool") or {}).get("driver") or {}).get("rules") or []


_BY_ID: dict[int, tuple[list, dict]] = {}


def _rules_by_id(rules: list[dict]) -> dict:
    """id → descriptor, built once per rules array (a run can hold thousands of rules,
    e.g. one per CVE, and results look their rule up one by one)."""
    hit = _BY_ID.get(id(rules))
    if hit is not None and hit[0] is rules:
        return hit[1]
    if len(_BY_ID) > 64:
        _BY_ID.clear()
    by_id = {r.get("id"): r for r in rules}
    _BY_ID[id(rules)] = (rules, by_id)
    return by_id


def _descriptor(result: dict, run: dict) -> dict | None:
    rules = _rules(run)
    ref = result.get("rule") or {}
    # Only driver rules are resolved; extension rules (toolComponent.index) are out of v0.1 scope.
    if ref.get("toolComponent") is not None:
        return None
    for idx in (ref.get("index"), result.get("ruleIndex")):
        if isinstance(idx, int) and 0 <= idx < len(rules):
            return rules[idx]
    rule_id = ref.get("id") or result.get("ruleId")
    if rule_id is None:
        return None
    by_id = _rules_by_id(rules)
    if rule_id in by_id:
        return by_id[rule_id]
    # §3.27.5: a hierarchical ruleId "a/b" may refer to descriptor "a"
    head = str(rule_id).split("/")[0]
    return by_id.get(head)


def _override(result: dict, run: dict, descriptor: dict | None, prop: str) -> Any:
    if descriptor is None:
        return None
    inv_index = (result.get("provenance") or {}).get("invocationIndex")
    invocations = run.get("invocations") or []
    if not isinstance(inv_index, int) or not 0 <= inv_index < len(invocations):
        return None
    rules = _rules(run)
    for ov in invocations[inv_index].get("ruleConfigurationOverrides") or []:
        ref = ov.get("descriptor") or {}
        if ref.get("toolComponent") is not None:
            continue
        idx = ref.get("index")
        hit = (isinstance(idx, int) and 0 <= idx < len(rules) and rules[idx] is descriptor) or (
            ref.get("id") is not None and ref.get("id") == descriptor.get("id"))
        if hit:
            value = (ov.get("configuration") or {}).get(prop)
            if value is not None:
                return value
    return None


def effective_level(result: dict, run: dict) -> tuple[str, str]:
    """Return (level, source) following SARIF §3.27.10."""
    kind = result.get("kind", "fail")
    if kind != "fail":
        return "none", "kind-not-fail"
    if result.get("level") is not None:
        return result["level"], "result"
    desc = _descriptor(result, run)
    ov = _override(result, run, desc, "level")
    if ov is not None:
        return ov, "override"
    default = ((desc or {}).get("defaultConfiguration") or {}).get("level")
    if default is not None:
        return default, "rule-default"
    return "warning", "sarif-default"


def effective_rank(result: dict, run: dict) -> float | None:
    """Return rank following SARIF §3.27.25; None when kind != fail (rank SHALL be absent)."""
    if result.get("kind", "fail") != "fail":
        return None
    if result.get("rank") is not None:
        return float(result["rank"])
    desc = _descriptor(result, run)
    ov = _override(result, run, desc, "rank")
    if ov is not None:
        return float(ov)
    default = ((desc or {}).get("defaultConfiguration") or {}).get("rank")
    if default is not None:
        return float(default)
    return -1.0


def _cwe_from_id(value: Any) -> int | None:
    m = re.fullmatch(r"(?i)(?:cwe[-_ ]?)?0*([1-9][0-9]*)", str(value).strip())
    return int(m.group(1)) if m else None


def extract_cwes(result: dict, run: dict) -> list[int]:
    """CWE IDs from rule relationships/taxa, result taxa, tags and a ``cwe`` property."""
    found: set[int] = set()
    taxonomies = run.get("taxonomies") or []

    def is_cwe_component(tc: dict | None) -> bool:
        if not tc:
            return False
        name = tc.get("name")
        idx = tc.get("index")
        if name is None and isinstance(idx, int) and 0 <= idx < len(taxonomies):
            name = taxonomies[idx].get("name")
        return str(name or "").lower() == "cwe"

    desc = _descriptor(result, run) or {}
    for rel in desc.get("relationships") or []:
        target = rel.get("target") or {}
        if is_cwe_component(target.get("toolComponent")):
            cwe = _cwe_from_id(target.get("id"))
            if cwe:
                found.add(cwe)
    for taxon in result.get("taxa") or []:
        if is_cwe_component(taxon.get("toolComponent")):
            cwe = _cwe_from_id(taxon.get("id"))
            if cwe:
                found.add(cwe)
    for props in (desc.get("properties") or {}, result.get("properties") or {}):
        tags = props.get("tags") or []
        for tag in [tags] if isinstance(tags, str) else tags:
            found.update(int(m.group(1)) for m in _CWE_TAG.finditer(str(tag)))
        raw = props.get("cwe")
        for item in raw if isinstance(raw, list) else ([raw] if raw is not None else []):
            cwe = _cwe_from_id(item)
            if cwe:
                found.add(cwe)
    return sorted(found)


def _location(result: dict, run: dict) -> dict[str, Any]:
    out: dict[str, Any] = {"uri": None, "uri_base_id": None, "start_line": None,
                           "end_line": None, "start_col": None, "snippet_sha256": None,
                           "logical_location": None}
    locs = result.get("locations") or []
    if not locs:
        return out
    loc = locs[0]
    phys = loc.get("physicalLocation") or {}
    art = phys.get("artifactLocation") or {}
    uri, base = art.get("uri"), art.get("uriBaseId")
    idx = art.get("index")
    artifacts = run.get("artifacts") or []
    if uri is None and isinstance(idx, int) and 0 <= idx < len(artifacts):
        a_loc = artifacts[idx].get("location") or {}
        uri, base = a_loc.get("uri"), a_loc.get("uriBaseId", base)
    region = phys.get("region") or {}
    start = region.get("startLine")
    snippet = (region.get("snippet") or {}).get("text")
    logical = (loc.get("logicalLocations") or [{}])[0]
    out.update(
        uri=uri, uri_base_id=base, start_line=start,
        end_line=region.get("endLine", start), start_col=region.get("startColumn"),
        snippet_sha256=sha256_text(snippet) if snippet is not None else None,
        logical_location=logical.get("fullyQualifiedName") or logical.get("name"),
    )
    return out


def _flow_length(result: dict) -> int:
    best = 0
    for flow in result.get("codeFlows") or []:
        for tf in flow.get("threadFlows") or []:
            best = max(best, len(tf.get("locations") or []))
    return best


def _message(result: dict) -> str | None:
    msg = result.get("message") or {}
    return msg.get("text") if msg.get("text") is not None else msg.get("id")


def normalize_log(doc: dict, *, tier: str = "public", start_index: int = 0
                  ) -> tuple[list[Finding], dict[str, Any]]:
    """Convert a SARIF log to Findings. Returns (findings, stats incl. conversion loss)."""
    errs = structural_errors(doc)
    if errs:
        raise SarifError("; ".join(errs))
    findings: list[Finding] = []
    loss: Counter[str] = Counter()
    level_sources: Counter[str] = Counter()
    dropped_fp: Counter[str] = Counter()
    seq = start_index
    for r_i, run in enumerate(doc["runs"]):
        driver = run["tool"]["driver"]
        tool = driver["name"]
        version = driver.get("semanticVersion") or driver.get("version")
        for j, res in enumerate(run.get("results") or []):
            for key in res:
                if key not in _CONSUMED:
                    loss[key] += 1
            desc = _descriptor(res, run)
            level, source = effective_level(res, run)
            level_sources[source] += 1
            loc = _location(res, run)
            rule_id = (res.get("ruleId") or (res.get("rule") or {}).get("id")
                       or (desc or {}).get("id"))
            content = "\x1f".join(str(x) for x in (
                tool, rule_id, loc["uri"], loc["start_line"], loc["start_col"], _message(res)))
            seq += 1
            findings.append(Finding(
                finding_id=f"F{seq:06d}-{sha256_text(content)[:12]}",
                tool=tool, tool_version=version, run_index=r_i, result_index=j, tier=tier,
                rule_id=rule_id, rule_name=(desc or {}).get("name"),
                cwe=extract_cwes(res, run), kind=res.get("kind", "fail"),
                level=level, level_source=source, rank=effective_rank(res, run),
                flow_length=_flow_length(res), message=_message(res),
                fingerprints=_real_fingerprints(res.get("fingerprints"), dropped_fp),
                partial_fingerprints=_real_fingerprints(res.get("partialFingerprints"),
                                                        dropped_fp),
                **loc,
            ))
    stats = {
        "results": len(findings),
        "conversion_loss": dict(sorted(loss.items())),
        "level_source": dict(sorted(level_sources.items())),
        "placeholder_fingerprints_dropped": dict(sorted(dropped_fp.items())),
    }
    return findings, stats


def normalize_file(path: str | Path, *, tier: str = "public", start_index: int = 0,
                   schema_path: str | Path | None = None) -> tuple[list[Finding], dict[str, Any]]:
    doc = read_json(path)
    findings, stats = normalize_log(doc, tier=tier, start_index=start_index)
    if schema_path is not None and Path(schema_path).exists():
        stats["schema_validation"] = {"performed": True,
                                      "errors": schema_validation_errors(doc, schema_path)}
    else:
        stats["schema_validation"] = {"performed": False, "errors": []}
    return findings, stats
