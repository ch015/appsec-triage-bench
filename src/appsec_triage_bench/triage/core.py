"""Fingerprints, de-duplication, scores, baseline states and decisions for ``atb triage``.

Everything here is deterministic and explainable: every score carries the list of
signals that produced it. The weights are hand-set defaults (DESIGN §15), not fitted
to data; docs/triage.md says what they are and how they were checked.
"""

from __future__ import annotations

import math
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date
from pathlib import PurePosixPath
from typing import Any

from ..util import sha256_text
from .inputs import Item

FINGERPRINT_VERSION = "atb1"

# ---------------------------------------------------------------- path context
_TEST_DIRS = {"test", "tests", "testing", "__tests__", "spec", "specs", "testdata",
              "test-data", "fixtures", "e2e", "it"}
_VENDOR_DIRS = {"vendor", "vendors", "third_party", "third-party", "thirdparty", "external",
                "node_modules", "site-packages", "bower_components", ".venv", "venv"}
_EXAMPLE_DIRS = {"example", "examples", "sample", "samples", "demo", "demos", "docs", "doc"}
_TEST_FILE = re.compile(r"(^test_.*\.py$|_test\.(py|go)$|^conftest\.py$|Tests?\.(java|kt)$|"
                        r"\.(test|spec)\.[cm]?[jt]sx?$|_spec\.rb$|Test\.php$)")
_GENERATED_FILE = re.compile(r"(_pb2(_grpc)?\.py$|\.pb\.go$|\.pb\.gw\.go$|_generated\.|"
                             r"\.generated\.|\.min\.js$|\.bundle\.js$)")


def path_context(uri: str | None) -> list[str]:
    if not uri:
        return []
    p = PurePosixPath(uri)
    dirs = {d.lower() for d in p.parts[:-1]}
    out = []
    if dirs & _TEST_DIRS or _TEST_FILE.search(p.name) or "src/test/" in uri:
        out.append("test")
    if dirs & _VENDOR_DIRS:
        out.append("vendored")
    if _GENERATED_FILE.search(p.name) or "generated" in dirs:
        out.append("generated")
    if dirs & _EXAMPLE_DIRS:
        out.append("example")
    return out


_SUPPRESS_COMMENT = re.compile(
    r"(?i)(#\s*nosec\b|//\s*#?nosec\b|\bnosemgrep\b|\bNOSONAR\b|\blgtm\[|\bcodeql\[|"
    r"@SuppressFBWarnings|\bnoqa:\s*S\d|\bpragma:\s*allowlist secret|gitleaks:allow|"
    r"trivy:ignore)")


# ---------------------------------------------------------------- CWE families
# Different tools name the same weakness with sibling CWEs (e.g. 327 vs 328 for weak
# hashing). Two results may merge across tools only when their CWEs share a family.
_FAMILIES: dict[str, set[int]] = {
    "sqli": {89, 564, 943}, "cmdi": {77, 78, 88}, "path": {22, 23, 36, 73, 98},
    "xss": {79, 80, 83, 116}, "crypto": {326, 327, 328, 916, 759, 760},
    "random": {330, 331, 335, 338}, "deser": {502}, "xxe": {611, 776, 827},
    "ldap": {90}, "xpath": {643}, "redirect": {601}, "ssrf": {918},
    "cookie": {614, 1004, 315, 539}, "trust": {501}, "secret": {259, 321, 798},
    "codeinj": {94, 95, 1336}, "log": {117}, "tls": {295, 297, 319},
    "tmp": {377, 378, 379}, "redos": {1333}, "perm": {732, 276},
}
_FAMILY_OF = {c: name for name, cs in _FAMILIES.items() for c in cs}


def cwe_families(cwes: list[int]) -> set[str]:
    return {_FAMILY_OF.get(c, f"cwe-{c}") for c in cwes}


# ---------------------------------------------------------------- severity
LEVEL_SEVERITY = {"error": 7.0, "warning": 4.0, "note": 2.0, "none": 0.5}
TOOL_SEVERITY = {"CRITICAL": 9.5, "HIGH": 7.5, "ERROR": 7.0, "MEDIUM": 5.0,
                 "WARNING": 4.0, "LOW": 2.5, "RECOMMENDATION": 2.0, "INFO": 1.0,
                 "UNKNOWN": 4.0}


# Tools that write the same severity on every result, so it says nothing: Ruff 0.17.6
# sets level "error" and rule property problem.severity "error" on every rule (its real
# SARIF, checked 2026-12-03). Only a security-severity number would count for them.
UNIFORM_LEVEL_TOOLS = {"ruff"}


def item_severity(it: Item) -> tuple[float, str]:
    if it.security_severity is not None:
        return it.security_severity, f"{it.tool} security-severity {it.security_severity:g}"
    if it.tool.lower() in UNIFORM_LEVEL_TOOLS:
        return 4.0, f"{it.tool} sets the same severity on every result; unknown (4)"
    if it.tool_severity in TOOL_SEVERITY:
        return TOOL_SEVERITY[it.tool_severity], f"{it.tool} severity {it.tool_severity}"
    return LEVEL_SEVERITY.get(it.level, 4.0), f"SARIF level {it.level}"


def _known_severity(it: Item) -> bool:
    return it.security_severity is not None or it.tool.lower() not in UNIFORM_LEVEL_TOOLS


def issue_severity(members) -> tuple[float, str]:
    """Highest member severity; a member whose severity is unknown counts only when no
    member has a known one."""
    known = [m for m in members if _known_severity(m.item)]
    return max(item_severity(m.item) for m in (known or members))


# Rule numbering shared between tools: Ruff's flake8-bandit rules S### are Bandit's
# B### checks under the same number. Neither Ruff nor some Bandit rules carry a CWE that
# would let them merge, so same-line results of equivalent rules merge directly.
def rule_equivalence(tool: str, rule_id: str) -> str | None:
    t = tool.lower()
    m = re.fullmatch(r"([BS])(\d{3})", rule_id or "")
    if m and ((t == "bandit" and m.group(1) == "B") or (t == "ruff" and m.group(1) == "S")):
        return f"bandit-{m.group(2)}"
    return None


# ---------------------------------------------------------------- fingerprints
def _norm(text: str | None) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


@dataclass
class Fingerprinted:
    item: Item
    fingerprint: str
    basis: str            # line-text | snippet | package | native | line-number
    line_text: str | None
    context: list[str]
    inline_suppression: bool
    move_key: str | None = None   # same finding in a file with another directory


def fingerprint_items(items: list[Item], resolver) -> dict[str, Fingerprinted]:
    """item key → fingerprint. Line *text* based, so a finding keeps its fingerprint
    when lines are inserted above it; an occurrence index separates identical lines."""
    out: dict[str, Fingerprinted] = {}
    seen: Counter[tuple] = Counter()
    exact: dict[tuple, str] = {}
    order = sorted(items, key=lambda x: (x.tool, x.rule_id, x.uri or "", x.start_line or 0,
                                         x.start_col or 0, x.key))
    for it in order:
        text = resolver.line(it.uri, it.start_line)
        prev = resolver.line(it.uri, it.start_line - 1) if it.start_line else None
        inline = bool(text and _SUPPRESS_COMMENT.search(text)) or bool(
            prev and _SUPPRESS_COMMENT.search(prev))
        if it.kind == "sca":
            basis, norm = "package", "\x1f".join(
                [it.vuln_id or it.rule_id, it.package or "", it.uri or ""])
        elif text is not None:
            basis, norm = "line-text", _norm(text)
        elif it.snippet:
            basis, norm = "snippet", _norm(it.snippet.splitlines()[0] if it.snippet else "")
        elif it.native_fingerprints:
            k = sorted(it.native_fingerprints)[0]
            basis, norm = "native", f"{k}={it.native_fingerprints[k]}"
        else:
            basis, norm = "line-number", str(it.start_line)
        dup = (it.tool, it.rule_id, it.uri, it.start_line, it.start_col, it.end_line)
        if dup in exact:  # the same result reported twice (e.g. two runs merged)
            fp = exact[dup]
        else:
            k = (it.kind, it.tool, it.rule_id, it.uri, norm)
            seen[k] += 1
            fp = FINGERPRINT_VERSION + ":" + sha256_text(
                "\x1f".join(str(x) for x in (*k, seen[k])))[:32]
            exact[dup] = fp
        mk = None
        if it.uri and basis in ("line-text", "snippet"):
            mk = "mv:" + sha256_text("\x1f".join(str(x) for x in (
                it.kind, it.tool, it.rule_id, PurePosixPath(it.uri).name, norm, seen[k])))[:32]
        out[it.key] = Fingerprinted(it, fp, basis, text, path_context(it.uri), inline, mk)
    return out


# ---------------------------------------------------------------- de-duplication
class _UF:
    def __init__(self, keys):
        self.p = {k: k for k in keys}

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            lo, hi = sorted((ra, rb))
            self.p[hi] = lo


def _nearest(f: Fingerprinted, cands: list[Fingerprinted], ls: list[int],
             fams: dict[str, set[str]], window: int) -> str | None:
    line = f.item.start_line
    best = None
    for g in cands[bisect_left(ls, line - window):bisect_right(ls, line + window)]:
        if fams[g.item.key] & fams[f.item.key]:
            c = (abs(g.item.start_line - line), g.item.start_line, g.item.key)
            if best is None or c < best:
                best = c
    return best[2] if best else None


def group_items(fps: dict[str, Fingerprinted], window: int) -> list[list[str]]:
    """Clusters of item keys that report the same problem.

    * same fingerprint (a duplicate result) → same issue;
    * SAST/secret, different tools: same file, lines within ``window``, a shared CWE
      family, and each is the other's nearest such result (mutual nearest neighbours,
      so one result cannot chain two results of another tool together);
    * SCA: same vulnerability ID and package in the same manifest, any tool.
    """
    keys = sorted(fps)
    uf = _UF(keys)
    by_fp: dict[str, list[str]] = defaultdict(list)
    for k in keys:
        by_fp[fps[k].fingerprint].append(k)
    for ks in by_fp.values():
        for k in ks[1:]:
            uf.union(ks[0], k)
    sca: dict[tuple, list[str]] = defaultdict(list)
    by_uri: dict[str, list[Fingerprinted]] = defaultdict(list)
    for k in keys:
        f = fps[k]
        it = f.item
        if it.kind == "sca":
            if it.vuln_id and it.package:
                sca[(it.vuln_id, it.package.lower(), it.uri)].append(k)
        elif it.uri and it.start_line is not None and it.cwe:
            by_uri[it.uri].append(f)
    for ks in sca.values():
        for k in ks[1:]:
            uf.union(ks[0], k)
    same_line: dict[tuple, list[str]] = defaultdict(list)
    for k in keys:
        it = fps[k].item
        eq = rule_equivalence(it.tool, it.rule_id)
        if eq and it.uri and it.start_line is not None:
            same_line[(it.uri, it.start_line, eq)].append(k)
    for ks in same_line.values():
        if len({fps[k].item.tool for k in ks}) > 1:
            for k in ks[1:]:
                uf.union(ks[0], k)
    for fs in by_uri.values():
        per_tool: dict[str, list[Fingerprinted]] = defaultdict(list)
        for f in sorted(fs, key=lambda f: (f.item.start_line, f.item.key)):
            per_tool[f.item.tool].append(f)
        if len(per_tool) < 2:
            continue
        lines = {t: [f.item.start_line for f in v] for t, v in per_tool.items()}
        fams = {f.item.key: cwe_families(f.item.cwe) for f in fs}

        tool_of = {f.item.key: f.item.tool for f in fs}
        near: dict[tuple[str, str], str | None] = {}
        for f in fs:
            for t in per_tool:
                if t != f.item.tool:
                    near[(f.item.key, t)] = _nearest(f, per_tool[t], lines[t], fams,
                                                     window)
        for (a, _t), b in near.items():
            if b is not None and near.get((b, tool_of[a])) == a:
                uf.union(a, b)
    groups: dict[str, list[str]] = defaultdict(list)
    for k in keys:
        groups[uf.find(k)].append(k)
    return sorted(groups.values(), key=lambda g: g[0])


# ---------------------------------------------------------------- scores
_PRIOR = {"sast": -0.85, "sca": -2.2, "secret": -1.4, "config": -1.4}
BUCKETS = (("critical", 85.0), ("high", 65.0), ("medium", 40.0), ("low", 15.0),
           ("info", 0.0))
BUCKET_ORDER = [b for b, _ in BUCKETS]


def bucket_of(score: float) -> str:
    for name, lo in BUCKETS:
        if score >= lo:
            return name
    return "info"


def _sig(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


RULE_HISTORY_MIN = 3


def fp_likelihood(members: list[Fingerprinted], kind: str,
                  history: dict[tuple[str, str], Counter] | None = None
                  ) -> tuple[float, list[dict]]:
    """Heuristic probability that the issue is a false positive or not actionable.

    ``history``: per (tool, rule) counts of the user's own decisions in this run
    (``false-positive`` vs ``accepted-risk``). With at least RULE_HISTORY_MIN decisions
    on a rule, its false-positive share moves the log-odds by up to ±2."""
    reasons: list[dict] = []

    def add(signal: str, effect: float, text: str) -> None:
        reasons.append({"signal": signal, "effect": effect, "text": text})

    logit = _PRIOR.get(kind, -0.85)
    add("prior", logit, f"starting point for {kind} results")
    ctx = set().union(*(m.context for m in members))
    if "test" in ctx:
        add("test-code", 1.6, "in test code")
    if "vendored" in ctx:
        add("vendored", 1.0, "in vendored or third-party code")
    if "generated" in ctx:
        add("generated", 1.0, "in generated or minified code")
    if "example" in ctx and "test" not in ctx:
        add("example-code", 0.8, "in example, sample or docs code")
    if any(m.inline_suppression for m in members):
        add("inline-suppression", 2.5, "a suppression comment is on or above the line")
    if any(m.item.suppressed for m in members):
        add("sarif-suppression", 3.0, "the tool marked the result as suppressed")
    confs = {m.item.confidence for m in members if m.item.confidence}
    if "high" in confs:
        add("confidence-high", -0.6, "a tool reports high confidence")
    elif confs == {"low"}:
        add("confidence-low", 0.9, "tools report only low confidence")
    if any(m.item.flow_steps >= 2 for m in members):
        add("dataflow", -0.7, "a tool shows a source-to-sink data flow")
    tools = sorted({m.item.tool for m in members})
    if len(tools) >= 2:
        add("corroborated", -0.9, f"reported by {len(tools)} tools: {', '.join(tools)}")
    if history:
        seen: set[tuple[str, str]] = set()
        for m in members:
            key = (m.item.tool, m.item.rule_id)
            c = history.get(key)
            if key in seen or not c:
                continue
            seen.add(key)
            n = c["false-positive"] + c["accepted-risk"]
            if n >= RULE_HISTORY_MIN:
                share = c["false-positive"] / n
                add("rule-history", round(4.0 * (share - 0.5), 3),
                    f"{c['false-positive']} of {n} decided results of {m.item.tool} "
                    f"{m.item.rule_id} were false positives")
    logit = sum(r["effect"] for r in reasons)
    return round(_sig(logit), 4), reasons


def priority(members: list[Fingerprinted], kind: str, p_fp: float,
             kev: set[str]) -> tuple[float, str, list[dict], float]:
    reasons: list[dict] = []
    sev, why = issue_severity(members)
    base = sev * 10
    reasons.append({"signal": "severity", "effect": round(base, 2), "text": why})
    tools = sorted({m.item.tool for m in members})
    if len(tools) >= 2:
        bonus = min(10.0, 5.0 * (len(tools) - 1))
        reasons.append({"signal": "corroborated", "effect": bonus,
                        "text": f"reported by {len(tools)} tools"})
    if any(m.item.flow_steps >= 2 for m in members):
        reasons.append({"signal": "dataflow", "effect": 5.0,
                        "text": "source-to-sink data flow shown"})
    if kind == "sca":
        ids = {m.item.vuln_id for m in members if m.item.vuln_id}
        if ids & kev:
            reasons.append({"signal": "kev", "effect": 15.0,
                            "text": f"{', '.join(sorted(ids & kev))} is in the CISA KEV "
                                    "catalog given with --kev"})
        fixed = sorted({m.item.fixed for m in members if m.item.fixed})
        if fixed:
            reasons.append({"signal": "fix-available", "effect": 3.0,
                            "text": f"fixed in {', '.join(fixed)}"})
    raw = max(0.0, min(100.0, sum(r["effect"] for r in reasons)))
    factor = 1.0 - 0.6 * p_fp
    reasons.append({"signal": "fp-likelihood", "effect": round(raw * factor - raw, 2),
                    "text": f"scaled by (1 - 0.6 x FP likelihood {p_fp:.2f})"})
    score = round(raw * factor, 1)
    return score, bucket_of(score), reasons, sev


# ---------------------------------------------------------------- decisions
DECISION_STATUSES = ("false-positive", "accepted-risk")


@dataclass
class Decision:
    fingerprint: str
    status: str
    reason: str
    expires: date | None = None
    by: str | None = None


def parse_decisions(doc: Any, source: str) -> list[Decision]:
    entries = doc.get("decisions") if isinstance(doc, dict) else doc
    if not isinstance(entries, list):
        raise ValueError(f"{source}: expected a list of decisions (or {{decisions: [...]}})")
    out = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            raise ValueError(f"{source}: decision #{i + 1} is not a mapping")
        fp, st = e.get("fingerprint"), e.get("status")
        if not isinstance(fp, str) or not fp.startswith(FINGERPRINT_VERSION + ":"):
            raise ValueError(f"{source}: decision #{i + 1}: 'fingerprint' must be an "
                             f"{FINGERPRINT_VERSION}:... value from triage.json")
        if st not in DECISION_STATUSES:
            raise ValueError(f"{source}: decision #{i + 1}: status must be one of "
                             f"{', '.join(DECISION_STATUSES)}")
        reason = e.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"{source}: decision #{i + 1}: a non-empty 'reason' is required")
        exp = e.get("expires")
        if exp is not None and not isinstance(exp, date):
            try:
                exp = date.fromisoformat(str(exp))
            except ValueError as exc:
                raise ValueError(f"{source}: decision #{i + 1}: expires must be "
                                 "YYYY-MM-DD") from exc
        out.append(Decision(fp, st, reason.strip(), exp, e.get("by")))
    return out


# ---------------------------------------------------------------- issues + baseline
@dataclass
class Issue:
    issue_id: str
    fingerprint: str
    kind: str
    members: list[Fingerprinted]
    rep: Fingerprinted
    severity: float
    fp: float
    fp_reasons: list[dict]
    score: float
    bucket: str
    priority_reasons: list[dict]
    state: str = "new"
    baseline_issue: str | None = None
    state_note: str | None = None
    decision: dict | None = None
    member_fps: list[str] = field(default_factory=list)
    match: str | None = None              # how the baseline match was made
    baseline_bucket: str | None = None
    gate_new: bool = True                 # counted by a gate with scope "new"
    gate_reason: str | None = None


def build_issues(fps: dict[str, Fingerprinted], groups: list[list[str]],
                 kev: set[str]) -> list[Issue]:
    issues = []
    for g in groups:
        members = [fps[k] for k in g]
        kind = Counter(m.item.kind for m in members).most_common(1)[0][0]
        # deterministic representative: highest severity, then names
        rep = sorted(members, key=lambda m: (not _known_severity(m.item),
                                             -item_severity(m.item)[0], m.item.tool,
                                             m.item.rule_id, m.item.uri or "",
                                             m.item.start_line or 0, m.item.key))[0]
        p, fp_r = fp_likelihood(members, kind)
        score, bucket, pr_r, sev = priority(members, kind, p, kev)
        mfps = sorted({m.fingerprint for m in members})
        issues.append(Issue(issue_id="", fingerprint=rep.fingerprint, kind=kind,
                            members=members, rep=rep, severity=round(sev, 2), fp=p, fp_reasons=fp_r,
                            score=score, bucket=bucket, priority_reasons=pr_r,
                            member_fps=mfps))
    issues.sort(key=lambda i: (-i.score, i.rep.item.uri or "", i.rep.item.start_line or 0,
                               i.fingerprint))
    for n, i in enumerate(issues, 1):
        i.issue_id = f"I{n:05d}"
    return issues


def compare_baseline(issues: list[Issue], prev: list[dict], window: int = 3
                     ) -> list[dict]:
    """Set Issue.state (new/unchanged/updated); return previous issues now absent."""
    by_fp: dict[str, list[int]] = defaultdict(list)
    for n, p in enumerate(prev):
        for fp in p.get("member_fingerprints") or [p["fingerprint"]]:
            by_fp[fp].append(n)
    used: set[int] = set()
    for i in issues:
        hits = Counter(n for fp in i.member_fps for n in by_fp.get(fp, ()) if n not in used)
        if not hits:
            continue
        n = sorted(hits.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        used.add(n)
        p = prev[n]
        i.baseline_issue = p.get("issue_id")
        i.match = "fingerprint"
        i.baseline_bucket = (p.get("priority") or {}).get("bucket")
        same = (sorted(p.get("member_fingerprints") or []) == i.member_fps
                and p.get("severity") == i.severity)
        i.state = "unchanged" if same else "updated"
        if not same:
            i.state_note = "the tools reporting it or its severity changed"
        loc = p.get("location") or {}
        if loc.get("start_line") != i.rep.item.start_line or loc.get("uri") != i.rep.item.uri:
            i.state_note = (i.state_note + "; " if i.state_note else "") + (
                f"moved from {loc.get('uri')}:{loc.get('start_line')}")
    # second pass: the flagged line itself changed (same tool, rule and file, near line).
    # "Near" allows for the shift seen on the issues already matched in the same file
    # (lines inserted or removed above), so an edited line that also moved is found.
    shifts: dict[str, set[int]] = defaultdict(lambda: {0})
    prev_by_id = {p.get("issue_id"): p for p in prev}
    by_key: dict[tuple, list[int]] = defaultdict(list)
    for n, p in enumerate(prev):
        rule, loc = p.get("rule") or {}, p.get("location") or {}
        by_key[(rule.get("tool"), rule.get("id"), loc.get("uri"))].append(n)
    for i in issues:
        if i.baseline_issue is None:
            continue
        loc = (prev_by_id.get(i.baseline_issue) or {}).get("location") or {}
        r = i.rep.item
        if loc.get("uri") == r.uri and loc.get("start_line") is not None and r.start_line:
            shifts[r.uri].add(r.start_line - loc["start_line"])
    for i in issues:
        if i.baseline_issue is not None or i.kind == "sca":
            continue
        r = i.rep.item
        best = None
        for n in by_key.get((r.tool, r.rule_id, r.uri), ()):
            if n in used:
                continue
            loc = prev[n].get("location") or {}
            if r.start_line is not None and loc.get("start_line") is not None:
                d = min(abs(r.start_line - (loc["start_line"] + s)) for s in shifts[r.uri])
                if d <= window:
                    cand = (d, n)
                    if best is None or cand < best:
                        best = cand
        if best is not None:
            used.add(best[1])
            p = prev[best[1]]
            i.baseline_issue = p.get("issue_id")
            i.match = "line-changed"
            i.baseline_bucket = (p.get("priority") or {}).get("bucket")
            i.state = "updated"
            i.state_note = ("same tool, rule and file within " f"{window} lines (after the "
                            "shift of other issues in the file), but the flagged line changed")
    # third pass: the only unmatched result of its tool and rule in a file, before and
    # after, is the same finding edited and moved (e.g. a method rewritten).
    left: dict[tuple, list[Issue]] = defaultdict(list)
    for i in issues:
        if i.baseline_issue is None and i.kind != "sca":
            r = i.rep.item
            left[(r.tool, r.rule_id, r.uri)].append(i)
    for key, cur in left.items():
        olds = [n for n in by_key.get(key, ()) if n not in used]
        if len(cur) == 1 and len(olds) == 1:
            i, p = cur[0], prev[olds[0]]
            used.add(olds[0])
            i.baseline_issue = p.get("issue_id")
            i.match = "only-counterpart"
            i.baseline_bucket = (p.get("priority") or {}).get("bucket")
            i.state = "updated"
            loc = p.get("location") or {}
            i.state_note = ("the only result of this tool and rule in the file before and "
                            f"after; moved from line {loc.get('start_line')} and changed")
    # fourth pass: the file moved (e.g. requests/ → src/requests/): same tool, rule, file
    # name and flagged line text in another directory.
    by_move: dict[str, list[int]] = defaultdict(list)
    for n, p in enumerate(prev):
        if n not in used:
            for mk in p.get("member_move_keys") or []:
                by_move[mk].append(n)
    for i in issues:
        if i.baseline_issue is not None:
            continue
        hits = Counter(n for m in i.members if m.move_key
                       for n in by_move.get(m.move_key, ()) if n not in used)
        if not hits:
            continue
        n = sorted(hits.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        p = prev[n]
        old = (p.get("location") or {}).get("uri")
        if old == i.rep.item.uri:
            continue
        used.add(n)
        i.baseline_issue = p.get("issue_id")
        i.match = "moved-file"
        i.baseline_bucket = (p.get("priority") or {}).get("bucket")
        i.state = "updated"
        i.state_note = f"moved from {old} (same tool, rule, file name and line text)"
    for i in issues:
        set_gate_new(i)
    return [prev[n] for n in range(len(prev)) if n not in used]


def set_gate_new(i: Issue) -> None:
    """Whether a gate with scope "new" counts the issue (V-01). Besides new issues: a
    match by line proximity (the flagged line changed, so it may be a different
    finding), and any issue whose priority bucket went up since the baseline (higher
    severity, a new KEV entry, another tool agreeing)."""
    if i.baseline_issue is None:
        i.gate_new, i.gate_reason = True, "new"
    elif i.match in ("line-changed", "only-counterpart"):
        i.gate_new, i.gate_reason = True, "matched by proximity only; the flagged line changed"
    elif (i.baseline_bucket in BUCKET_ORDER
          and BUCKET_ORDER.index(i.bucket) < BUCKET_ORDER.index(i.baseline_bucket)):
        i.gate_new, i.gate_reason = True, f"priority rose from {i.baseline_bucket}"
    else:
        i.gate_new, i.gate_reason = False, None


def rescore_with_history(issues: list[Issue], kev: set[str]) -> dict[tuple[str, str], Counter]:
    """Per-rule decision counts from the decided issues, then re-score undecided issues
    whose rule has enough history. Returns the history used."""
    history: dict[tuple[str, str], Counter] = defaultdict(Counter)
    for i in issues:
        if i.decision:
            for key in {(m.item.tool, m.item.rule_id) for m in i.members}:
                history[key][i.decision["status"]] += 1
    if not history:
        return {}
    for i in issues:
        if i.decision:
            continue
        p, fp_r = fp_likelihood(i.members, i.kind, history)
        if p != i.fp:
            i.fp, i.fp_reasons = p, fp_r
            i.score, i.bucket, i.priority_reasons, _ = priority(i.members, i.kind, p, kev)
    issues.sort(key=lambda i: (-i.score, i.rep.item.uri or "", i.rep.item.start_line or 0,
                               i.fingerprint))
    for n, i in enumerate(issues, 1):
        i.issue_id = f"I{n:05d}"
    return history


def apply_decisions(issues: list[Issue], decisions: list[Decision], today: date
                    ) -> tuple[list[str], list[Decision]]:
    """Attach decisions; return (warnings, decisions that matched nothing)."""
    warnings = []
    by_fp = {}
    for d in decisions:
        if d.expires is not None and d.expires < today:
            warnings.append(f"decision for {d.fingerprint} expired on {d.expires}; "
                            "not applied")
            continue
        by_fp[d.fingerprint] = d
    hit: set[str] = set()
    for i in issues:
        for fp in i.member_fps:
            d = by_fp.get(fp)
            if d is not None:
                i.decision = {"status": d.status, "reason": d.reason, "by": d.by,
                              "expires": d.expires.isoformat() if d.expires else None,
                              "fingerprint": d.fingerprint}
                hit.add(fp)
                break
    unused = [d for f, d in sorted(by_fp.items()) if f not in hit]
    return warnings, unused
