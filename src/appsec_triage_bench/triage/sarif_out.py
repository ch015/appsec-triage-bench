"""Triaged SARIF output and the GitHub code scanning upload checks.

One run, tool ``appsec-triage-bench``: one result per de-duplicated issue, so GitHub
shows one alert where several tools reported the same problem. The other tools'
locations go in ``relatedLocations``. ``rank`` is the priority score (SARIF rank is
0-100), ``baselineState`` the comparison with ``--baseline``, and
``partialFingerprints["atbFingerprint/v1"]`` the triage fingerprint.

``github_problems`` checks the constraints that GitHub documents for uploads ("SARIF
support for code scanning", read 2026-12-02): relative file paths, a location with a
start line on every result, rule ids that resolve, and the per-file limits below.
Full JSON-Schema validation needs the OASIS schema file (``--sarif-schema``).
"""

from __future__ import annotations

import gzip
import json
import re
from typing import Any

from .. import __version__
from .core import Issue

GITHUB_LIMITS = {"runs": 20, "results_per_run": 25_000, "rules_per_run": 25_000,
                 "locations_per_result": 1_000, "related_per_result": 1_000,
                 "tags_per_rule": 20, "gzip_bytes": 10 * 1024 * 1024}
SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
_SLUG = re.compile(r"[^a-z0-9._-]+")


def _slug(tool: str) -> str:
    return _SLUG.sub("-", tool.lower()).strip("-") or "tool"


def _region(it) -> dict[str, Any]:
    r: dict[str, Any] = {"startLine": max(1, it.start_line)}
    if it.end_line and it.end_line >= r["startLine"]:
        r["endLine"] = it.end_line
    if it.start_col and it.start_col >= 1:
        r["startColumn"] = it.start_col
    return r


def build_sarif(issues: list[Issue], *, category: str) -> tuple[dict[str, Any], list[str]]:
    """Return (sarif, notes). Issues without a file and line are left out (noted)."""
    notes: list[str] = []
    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    results: list[dict] = []
    skipped = 0
    for iss in issues:
        it = iss.rep.item
        if not it.uri or it.start_line is None or iss.rep.item.path_status in ("absolute",
                                                                              "outside"):
            skipped += 1
            continue
        rid = f"{_slug(it.tool)}/{it.rule_id}"
        if rid not in rule_index:
            rule_index[rid] = len(rules)
            tags = ["security", iss.kind] + [f"external/cwe/cwe-{c:03d}" for c in it.cwe]
            rules.append({
                "id": rid, "name": it.rule_name or it.rule_id,
                "shortDescription": {"text": (it.rule_text or it.rule_id)[:1024]},
                "fullDescription": {"text": f"{it.rule_text or it.rule_id} (reported by "
                                            f"{it.tool})"[:1024]},
                "defaultConfiguration": {"level": it.level if it.level != "none" else "note"},
                **({"helpUri": it.help_uri} if it.help_uri else {}),
                "properties": {"tags": tags[:GITHUB_LIMITS["tags_per_rule"]],
                               "security-severity": f"{iss.severity:.1f}",
                               "atb/sourceTool": it.tool}})
        else:
            props = rules[rule_index[rid]]["properties"]
            if float(props["security-severity"]) < iss.severity:
                props["security-severity"] = f"{iss.severity:.1f}"
        others = [m for m in iss.members if m is not iss.rep and m.item.uri
                  and m.item.start_line is not None
                  and m.item.path_status not in ("absolute", "outside")]
        tools = sorted({m.item.tool for m in iss.members})
        summary = (f"[atb] priority {iss.bucket} ({iss.score:g}), FP likelihood "
                   f"{iss.fp:.2f}" + (f"; reported by {', '.join(tools)}"
                                     if len(tools) > 1 else ""))
        res: dict[str, Any] = {
            "ruleId": rid, "ruleIndex": rule_index[rid],
            "level": it.level if it.level != "none" else "note",
            "message": {"text": f"{(it.message or it.rule_id).strip()}\n\n{summary}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": it.uri}, "region": _region(it)}}],
            "partialFingerprints": {"atbFingerprint/v1": iss.fingerprint},
            "rank": round(iss.score, 1),
            "properties": {"atb/issueId": iss.issue_id, "atb/priority": iss.bucket,
                           "atb/priorityScore": iss.score, "atb/fpLikelihood": iss.fp,
                           "atb/tools": tools, "atb/kind": iss.kind},
        }
        if iss.state:
            res["baselineState"] = iss.state
        if others:
            res["relatedLocations"] = [
                {"id": n, "message": {"text": f"also reported by {m.item.tool} "
                                              f"({m.item.rule_id})"},
                 "physicalLocation": {"artifactLocation": {"uri": m.item.uri},
                                      "region": _region(m.item)}}
                for n, m in enumerate(others[:GITHUB_LIMITS["related_per_result"]], 1)]
        if iss.decision:
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": f"{iss.decision['status']}: "
                                                     f"{iss.decision['reason']}"[:1000]}]
        results.append(res)
    if skipped:
        notes.append(f"{skipped} issue(s) without a repository-relative file and line are "
                     "in triage.json and the reports but not in the SARIF (GitHub needs both)")
    limit = GITHUB_LIMITS["results_per_run"]
    if len(results) > limit:
        notes.append(f"{len(results)} results exceed GitHub's {limit} per run; the SARIF "
                     f"keeps the {limit} with the highest priority")
        results = results[:limit]
        used = sorted({r["ruleId"] for r in results})
        keep = {rid: n for n, rid in enumerate(used)}
        rules = [rules[rule_index[rid]] for rid in used]
        for r in results:
            r["ruleIndex"] = keep[r["ruleId"]]
    doc = {
        "$schema": SCHEMA_URI, "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "appsec-triage-bench", "semanticVersion": __version__,
                                "informationUri": "https://github.com/ch015/appsec-triage-bench",
                                "rules": rules}},
            "automationDetails": {"id": category.rstrip("/") + "/"},
            "columnKind": "unicodeCodePoints",
            "results": results,
        }],
    }
    return doc, notes


def github_problems(doc: dict[str, Any]) -> list[str]:
    """Upload constraints GitHub documents for code scanning SARIF."""
    probs: list[str] = []
    runs = doc.get("runs") or []
    if doc.get("version") != "2.1.0":
        probs.append("version must be 2.1.0")
    if len(runs) > GITHUB_LIMITS["runs"]:
        probs.append(f"{len(runs)} runs > {GITHUB_LIMITS['runs']}")
    for r_i, run in enumerate(runs):
        driver = (run.get("tool") or {}).get("driver") or {}
        rules = driver.get("rules") or []
        ids = [r.get("id") for r in rules]
        if len(rules) > GITHUB_LIMITS["rules_per_run"]:
            probs.append(f"run {r_i}: {len(rules)} rules > limit")
        id_set = set(ids)
        if len(id_set) != len(ids):
            probs.append(f"run {r_i}: duplicate rule ids")
        for r in rules:
            if len((r.get("properties") or {}).get("tags") or []) > GITHUB_LIMITS["tags_per_rule"]:
                probs.append(f"run {r_i}: rule {r.get('id')} has more than 20 tags")
            sev = (r.get("properties") or {}).get("security-severity")
            if sev is not None:
                try:
                    ok = 0.0 <= float(sev) <= 10.0
                except ValueError:
                    ok = False
                if not ok:
                    probs.append(f"run {r_i}: rule {r.get('id')} security-severity {sev!r} "
                                 "is not a number from 0 to 10")
        results = run.get("results") or []
        if len(results) > GITHUB_LIMITS["results_per_run"]:
            probs.append(f"run {r_i}: {len(results)} results > limit")
        for j, res in enumerate(results):
            where = f"run {r_i} result {j}"
            if not (res.get("message") or {}).get("text"):
                probs.append(f"{where}: empty message")
            rid, idx = res.get("ruleId"), res.get("ruleIndex")
            if rid not in id_set:
                probs.append(f"{where}: ruleId {rid!r} not in rules")
            if idx is not None and (not 0 <= idx < len(rules) or rules[idx].get("id") != rid):
                probs.append(f"{where}: ruleIndex does not point at ruleId")
            locs = res.get("locations") or []
            if not locs:
                probs.append(f"{where}: no location")
            if len(locs) > GITHUB_LIMITS["locations_per_result"]:
                probs.append(f"{where}: too many locations")
            for loc in locs + (res.get("relatedLocations") or []):
                phys = loc.get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri") or ""
                if not uri or uri.startswith("/") or "://" in uri or uri.startswith("../"):
                    probs.append(f"{where}: uri {uri!r} is not repository-relative")
                if not isinstance((phys.get("region") or {}).get("startLine"), int):
                    probs.append(f"{where}: region.startLine missing")
            if res.get("baselineState") not in (None, "new", "unchanged", "updated", "absent"):
                probs.append(f"{where}: bad baselineState")
            rank = res.get("rank")
            if rank is not None and not 0 <= rank <= 100:
                probs.append(f"{where}: rank {rank} outside 0-100")
    size = len(gzip.compress(json.dumps(doc).encode("utf-8")))
    if size > GITHUB_LIMITS["gzip_bytes"]:
        probs.append(f"gzip size {size} bytes > 10 MiB")
    return probs
