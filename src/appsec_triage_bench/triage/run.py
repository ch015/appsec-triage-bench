"""``atb triage``: SARIF files in; JSON, Markdown, HTML and SARIF out; CI exit code.

Exit codes (docs/triage.md): 0 = no issue at or above ``--fail-on`` in scope;
1 = at least one; 2 = bad input or usage (nothing is written).
"""

from __future__ import annotations

import json
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from .. import __version__
from ..util import _round, read_yaml
from .core import (
    BUCKET_ORDER,
    FINGERPRINT_VERSION,
    Issue,
    apply_decisions,
    build_issues,
    compare_baseline,
    fingerprint_items,
    group_items,
    parse_decisions,
    rescore_with_history,
    set_gate_new,
)
from .inputs import InputError, load_items
from .paths import Resolver

FORMAT = "atb-triage/1"
ALL_FORMATS = ("json", "md", "html", "sarif")


@dataclass
class Options:
    sarif: list[str]
    out_dir: str
    repo: str | None = None
    baseline: str | None = None
    decisions: str | None = None
    kev: str | None = None
    fail_on: str = "never"
    fail_scope: str | None = None          # new | all; default: new with a baseline
    window: int = 3
    top: int = 50
    formats: tuple[str, ...] = ALL_FORMATS
    strip_prefix: list[str] = field(default_factory=list)
    category: str = "atb-triage"
    sarif_schema: str | None = None
    today: date | None = None


def _load_baseline(path: str) -> dict[str, Any]:
    p = Path(path)
    if p.is_dir():
        p = p / "triage.json"
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise InputError(f"--baseline {path}: no such file (give a triage.json or the "
                         "directory holding it)") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"--baseline {path}: not JSON ({exc.msg})") from exc
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise InputError(f"--baseline {path}: not an atb triage.json (format {FORMAT}); "
                         "a baseline is the triage.json of an earlier `atb triage` run")
    return doc


def _load_kev(path: str) -> set[str]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InputError(f"--kev {path}: cannot read JSON ({exc})") from exc
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list):
        raise InputError(f"--kev {path}: expected the CISA KEV JSON feed "
                         "(an object with a 'vulnerabilities' list)")
    return {str(v.get("cveID", "")).upper() for v in vulns if isinstance(v, dict)} - {""}


def _local_path_redactor(repo: str | None, strip: list[str]):
    """triage.json is shared as a CI artifact: replace the checkout's absolute path (and
    --strip-prefix values) in tool-written URIs with "<repo>" (m-08)."""
    roots = sorted({str(Path(repo).resolve())} if repo else set(), key=len, reverse=True)
    roots += [p.rstrip("/") for p in strip if p.strip("/")]

    def redact(text: str | None) -> str | None:
        if not text:
            return text
        for r in roots:
            text = text.replace("file://" + r, "<repo>").replace(r, "<repo>")
        return text
    return redact


def _shown_path(p: str | None) -> str | None:
    """A path the user gave, relative to the working directory when it is inside it."""
    if not p:
        return p
    try:
        return Path(p).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return p


def _issue_json(i: Issue, redact=lambda t: t) -> dict[str, Any]:
    r = i.rep.item
    return {
        "issue_id": i.issue_id, "fingerprint": i.fingerprint,
        "member_fingerprints": i.member_fps,
        "member_move_keys": sorted({m.move_key for m in i.members if m.move_key}),
        "kind": i.kind,
        "baseline_state": i.state, "baseline_issue": i.baseline_issue,
        "baseline_match": i.match, "state_note": i.state_note,
        "gate_new": i.gate_new, "gate_reason": i.gate_reason,
        "priority": {"score": i.score, "bucket": i.bucket, "reasons": i.priority_reasons},
        "fp_likelihood": {"score": i.fp, "reasons": i.fp_reasons},
        "severity": i.severity,
        "rule": {"tool": r.tool, "id": r.rule_id, "name": r.rule_name, "text": r.rule_text,
                 "help_uri": r.help_uri},
        "cwe": sorted({c for m in i.members for c in m.item.cwe}),
        "location": {"uri": redact(r.uri), "start_line": r.start_line, "end_line": r.end_line,
                     "path_status": r.path_status},
        "context": sorted(set().union(*(m.context for m in i.members))),
        "message": r.message,
        "package": ({"name": r.package, "installed": r.installed, "fixed": r.fixed,
                     "vuln_id": r.vuln_id} if i.kind == "sca" else None),
        "decision": i.decision,
        "tools": sorted({m.item.tool for m in i.members}),
        "members": [{
            "tool": m.item.tool, "tool_version": m.item.tool_version,
            "rule_id": m.item.rule_id, "level": m.item.level,
            "security_severity": m.item.security_severity,
            "tool_severity": m.item.tool_severity, "confidence": m.item.confidence,
            "cwe": m.item.cwe, "tool_cwe": m.item.tool_cwe, "uri": redact(m.item.uri),
            "raw_uri": redact(m.item.raw_uri),
            "start_line": m.item.start_line, "end_line": m.item.end_line,
            "message": m.item.message, "flow_steps": m.item.flow_steps,
            "fingerprint": m.fingerprint, "fingerprint_basis": m.basis,
            "sarif": {"input": m.item.input_index, "run": m.item.run_index,
                      "result": m.item.result_index},
        } for m in sorted(i.members, key=lambda m: (m.item.tool, m.item.rule_id,
                                                    m.item.start_line or 0, m.item.key))],
    }


def triage(opt: Options) -> tuple[dict[str, Any], int, dict[str, float]]:
    """Run triage; write outputs; return (triage.json document, exit code, timings).

    Timings are not written into triage.json so that the same inputs give the same bytes.
    """
    if not opt.sarif:
        raise InputError("give at least one SARIF file with --sarif")
    bad = [f for f in opt.formats if f not in ALL_FORMATS]
    if bad:
        raise InputError(f"unknown output format(s) {bad}; choose from {ALL_FORMATS}")
    if opt.fail_on != "never" and opt.fail_on not in BUCKET_ORDER:
        raise InputError(f"--fail-on must be never or one of {BUCKET_ORDER}")
    if opt.window < 0:
        raise InputError("--window must be 0 or more")
    t0 = time.perf_counter()
    resolver = Resolver(opt.repo, opt.strip_prefix)
    baseline = _load_baseline(opt.baseline) if opt.baseline else None
    kev = _load_kev(opt.kev) if opt.kev else set()
    decisions = []
    if opt.decisions:
        p = Path(opt.decisions)
        if not p.is_file():
            raise InputError(f"--decisions {opt.decisions}: no such file")
        try:
            decisions = parse_decisions(read_yaml(p), opt.decisions)
        except ValueError as exc:
            raise InputError(str(exc)) from exc
    items, inputs, warnings = load_items(opt.sarif, resolver)
    t_load = time.perf_counter()
    fps = fingerprint_items(items, resolver)
    groups = group_items(fps, opt.window)
    issues = build_issues(fps, groups, kev)
    absent: list[dict] = []
    if baseline is not None:
        absent = compare_baseline(issues, baseline.get("issues") or [], opt.window)
        if baseline.get("settings", {}).get("repo_given") != (opt.repo is not None):
            warnings.append("the baseline was made with a different --repo setting; "
                            "fingerprints use source lines only when --repo is given, so "
                            "states may be wrong. Use --repo for both runs")
    today = opt.today or date.today()
    dw, unused = apply_decisions(issues, decisions, today)
    warnings += dw
    history = rescore_with_history(issues, kev)
    for i in issues:  # buckets may have moved with the decision history
        set_gate_new(i)
    if unused:
        warnings.append(f"{len(unused)} decision(s) matched no current issue")
    tools_in = {it.tool for it in items}
    if len(tools_in) > 1:
        no_cwe = Counter(it.tool for it in items if it.kind in ("sast", "secret")
                         and not it.cwe)
        for tool, n in sorted(no_cwe.items()):
            warnings.append(
                f"{n} result(s) from {tool} carry no CWE: they merge with other tools' "
                "results only by a known rule equivalence on the same line (Ruff S### = "
                "Bandit B###), otherwise they stay separate issues")
    status = Counter(f.item.path_status for f in fps.values())
    if status.get("missing") or status.get("absolute") or status.get("outside"):
        warnings.append(
            f"{status.get('missing', 0) + status.get('absolute', 0) + status.get('outside', 0)}"
            " result(s) point at files not found under --repo (see path_status); give "
            "--repo and, for container paths, --strip-prefix")
    if opt.repo is None:
        warnings.append("no --repo: fingerprints fall back to SARIF snippets or line "
                        "numbers, which are less stable across commits")
    basis = Counter(f.basis for f in fps.values())
    if basis.get("line-number"):
        warnings.append(f"{basis['line-number']} result(s) are fingerprinted by line number "
                        "only (source line not readable); they are reported as new/absent "
                        "when lines move")
    # ---- gate
    scope = opt.fail_scope or ("new" if baseline is not None else "all")
    breaching = []
    if opt.fail_on != "never":
        limit = BUCKET_ORDER.index(opt.fail_on)
        for i in issues:
            if BUCKET_ORDER.index(i.bucket) > limit or i.decision:
                continue
            if any(m.item.suppressed for m in i.members):
                continue
            if scope == "new" and not i.gate_new:
                continue
            breaching.append(i.issue_id)
    code = 1 if breaching else 0
    redact = _local_path_redactor(opt.repo, opt.strip_prefix)
    t_end = time.perf_counter()
    states = Counter(i.state for i in issues)
    doc = {
        "format": FORMAT, "tool": {"name": "appsec-triage-bench", "version": __version__},
        "fingerprint_version": FINGERPRINT_VERSION,
        "settings": {"repo_given": opt.repo is not None, "window": opt.window,
                     "fail_on": opt.fail_on, "fail_scope": scope,
                     "baseline": _shown_path(opt.baseline),
                     "decisions": _shown_path(opt.decisions),
                     "kev_entries": len(kev), "strip_prefix": opt.strip_prefix},
        "inputs": [{"path": _shown_path(x.path), "sha256": x.sha256, "bytes": x.size,
                    "tools": x.tools,
                    "runs": x.run_count, "results": x.results,
                    "automation_ids": x.automation_ids} for x in inputs],
        "summary": {
            "results": len(items), "issues": len(issues),
            "merged_results": len(items) - len(issues),
            "by_bucket": {b: sum(1 for i in issues if i.bucket == b) for b in BUCKET_ORDER},
            "by_kind": dict(sorted(Counter(i.kind for i in issues).items())),
            "by_tool": dict(sorted(Counter(it.tool for it in items).items())),
            "multi_tool_issues": sum(1 for i in issues
                                     if len({m.item.tool for m in i.members}) > 1),
            "baseline": ({"new": states.get("new", 0),
                          "unchanged": states.get("unchanged", 0),
                          "updated": states.get("updated", 0), "absent": len(absent)}
                         if baseline is not None else None),
            "decided": sum(1 for i in issues if i.decision),
            "rules_with_decision_history": sum(
                1 for c in history.values() if sum(c.values()) >= 3),
            "path_status": dict(sorted(status.items())),
            "fingerprint_basis": dict(sorted(basis.items())),
        },
        "gate": {"fail_on": opt.fail_on, "scope": scope, "breaching": breaching,
                 "exit_code": code},
        "issues": [_issue_json(i, redact) for i in issues],
        "absent": [{k: p.get(k) for k in ("issue_id", "fingerprint", "member_fingerprints",
                                          "kind", "rule", "location", "priority", "message")}
                   for p in absent],
        "warnings": warnings,
    }
    from ..model import require_valid

    # The documented contract for consumers. Checking every issue doubles the run time
    # on large inputs, so the run checks the structure and a sample; tests check all.
    require_valid({**doc, "issues": doc["issues"][:200], "absent": doc["absent"][:200]},
                  "triage.schema.json")
    _write(opt, doc, issues)
    timings = {"load_s": round(t_load - t0, 3), "triage_s": round(t_end - t0, 3),
               "total_s": round(time.perf_counter() - t0, 3)}
    return doc, code, timings


def _write(opt: Options, doc: dict[str, Any], issues: list[Issue]) -> None:
    from .render import render_html, render_markdown
    from .sarif_out import build_sarif, github_problems

    out = Path(opt.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if "sarif" in opt.formats:
        sarif, notes = build_sarif(issues, category=opt.category)
        probs = github_problems(sarif)
        schema_errs = None
        if opt.sarif_schema:
            from ..normalize.sarif import schema_validation_errors
            schema_errs = schema_validation_errors(sarif, opt.sarif_schema)
        doc["sarif_output"] = {"file": "triaged.sarif", "results": len(sarif["runs"][0]["results"]),
                               "github_checks": probs, "notes": notes,
                               "schema_validated": schema_errs is not None,
                               "schema_errors": schema_errs or []}
        doc["warnings"] += notes
        if probs or schema_errs:
            doc["warnings"].append("triaged.sarif failed upload checks: "
                                   + "; ".join((probs + (schema_errs or []))[:5]))
        (out / "triaged.sarif").write_text(json.dumps(sarif, ensure_ascii=False,
                                                      separators=(",", ":")) + "\n",
                                           encoding="utf-8")
    if "json" in opt.formats:
        # Compact (C encoder) and sorted: large inputs make indented JSON slow to write.
        (out / "triage.json").write_text(
            json.dumps(_round(doc), sort_keys=True, ensure_ascii=False,
                       separators=(",", ":")) + "\n", encoding="utf-8")
    if "md" in opt.formats:
        (out / "report.md").write_text(render_markdown(doc, opt.top), encoding="utf-8")
    if "html" in opt.formats:
        (out / "report.html").write_text(render_html(doc, opt.top), encoding="utf-8")
