"""Markdown and single-file HTML reports for ``atb triage``.

All text that comes from SARIF (messages, rule names, paths) is untrusted: it is
escaped for HTML and for Markdown tables, and the HTML page has no scripts and loads
nothing from the network.
"""

from __future__ import annotations

import html
import re
from typing import Any

from .core import BUCKET_ORDER

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>|#!])")


def _clip(text: Any, n: int = 160) -> str:
    s = re.sub(r"\s+", " ", str(text if text is not None else "")).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def _md(text: Any, n: int = 160) -> str:
    return _MD_SPECIAL.sub(r"\\\1", _clip(text, n))


def _loc(i: dict) -> str:
    loc = i["location"]
    if not loc.get("uri"):
        return "-"
    return f"{loc['uri']}:{loc['start_line']}" if loc.get("start_line") else loc["uri"]


def _why(i: dict, k: int = 3) -> str:
    sig = [r for r in i["priority"]["reasons"] if r["signal"] != "fp-likelihood"]
    fp = [r for r in i["fp_likelihood"]["reasons"] if r["signal"] != "prior"]
    # The sign says which way a signal moves the FP likelihood (log-odds), so "a tool
    # reports high confidence" (−0.6) does not read as a reason to suspect an FP.
    parts = [r["text"] for r in sig[:k]] + [
        f"FP {'+' if r['effect'] > 0 else '−'}{abs(r['effect']):g}: {r['text']}"
        for r in fp[:k]]
    return "; ".join(parts)


def _gate_line(doc: dict) -> str:
    g = doc["gate"]
    if g["fail_on"] == "never":
        return "Gate: not set (`--fail-on never`), exit code 0."
    verdict = "FAIL" if g["breaching"] else "pass"
    return (f"Gate: `--fail-on {g['fail_on']}` on {g['scope']} issues: **{verdict}**, "
            f"{len(g['breaching'])} issue(s) at or above {g['fail_on']}, exit code "
            f"{g['exit_code']}.")


def render_markdown(doc: dict[str, Any], top: int) -> str:
    s = doc["summary"]
    out = ["# Triage report", ""]
    out.append(f"appsec-triage-bench {doc['tool']['version']}: {s['results']} results from "
               f"{len(doc['inputs'])} SARIF file(s) → **{s['issues']} issues** "
               f"({s['merged_results']} duplicate results merged, "
               f"{s['multi_tool_issues']} issues reported by more than one tool).")
    out.append("")
    b = s["baseline"]
    if b is not None:
        out.append(f"Baseline `{_md(doc['settings']['baseline'], 200)}`: **{b['new']} new**, "
                   f"{b['unchanged']} unchanged, {b['updated']} updated, "
                   f"{b['absent']} absent (fixed or no longer reported).")
    else:
        out.append("No baseline given: every issue is `new`.")
    out += ["", _gate_line(doc), ""]
    out += ["## Issues by priority", "", "| priority | issues | new |", "|---|---|---|"]
    for bk in BUCKET_ORDER:
        n = s["by_bucket"][bk]
        new = sum(1 for i in doc["issues"] if i["priority"]["bucket"] == bk
                  and i["baseline_state"] == "new")
        out.append(f"| {bk} | {n} | {new} |")
    out += ["", "## Inputs", "", "| file | tools | results | sha256 |", "|---|---|---|---|"]
    for x in doc["inputs"]:
        out.append(f"| {_md(x['path'], 80)} | {_md(', '.join(x['tools']))} | {x['results']} "
                   f"| `{x['sha256'][:12]}` |")
    shown = [i for i in doc["issues"] if not i["decision"]][:top]
    out += ["", f"## Top issues ({len(shown)} of "
                f"{sum(1 for i in doc['issues'] if not i['decision'])} undecided)", "",
            "| id | priority | FP | state | tools | rule | location | why |",
            "|---|---|---|---|---|---|---|---|"]
    for i in shown:
        out.append(
            f"| {i['issue_id']} | {i['priority']['bucket']} {i['priority']['score']:g} "
            f"| {i['fp_likelihood']['score']:.2f} | {i['baseline_state']} "
            f"| {_md(', '.join(i['tools']))} | {_md(i['rule']['id'], 60)} "
            f"| {_md(_loc(i), 80)} | {_md(_why(i), 220)} |")
    decided = [i for i in doc["issues"] if i["decision"]]
    if decided:
        out += ["", f"## Decided ({len(decided)}, not counted by the gate)", "",
                "| id | decision | reason | rule | location |", "|---|---|---|---|---|"]
        for i in decided:
            out.append(f"| {i['issue_id']} | {i['decision']['status']} "
                       f"| {_md(i['decision']['reason'], 120)} | {_md(i['rule']['id'], 60)} "
                       f"| {_md(_loc(i), 80)} |")
    if doc["absent"]:
        out += ["", f"## Absent since the baseline ({len(doc['absent'])})", "",
                "| baseline id | rule | location |", "|---|---|---|"]
        for a in doc["absent"][:top]:
            rule = a.get("rule") or {}
            loc = a.get("location") or {}
            out.append(f"| {a.get('issue_id')} | {_md(rule.get('tool'))}: "
                       f"{_md(rule.get('id'), 60)} | {_md(loc.get('uri'), 80)}:"
                       f"{loc.get('start_line')} |")
    if doc["warnings"]:
        out += ["", "## Warnings", ""] + [f"- {_md(w, 400)}" for w in doc["warnings"]]
    out += ["", "## How to read this", "",
            "- **priority** (0-100): tool severity, raised for agreement between tools, "
            "data-flow evidence, a known fix or a KEV entry, then scaled down by the FP "
            "likelihood. Buckets: critical ≥ 85, high ≥ 65, medium ≥ 40, low ≥ 15.",
            "- **FP** (0-1): heuristic likelihood that the issue is a false positive or not "
            "actionable (test or vendored code, suppression comments, low tool confidence; "
            "lowered by data flow and agreement). It is not a trained model; see "
            "docs/triage.md for its weights and how well it did on benchmark data.",
            "- **state**: `new`, `unchanged`, `updated` against `--baseline` (SARIF "
            "baselineState).", "- Full details, every reason and every tool result are in "
            "`triage.json`.", ""]
    return "\n".join(out)


_CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:24px;color:#1b1f24}
h1{font-size:22px}h2{font-size:17px;margin-top:28px}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border:1px solid #d0d7de;padding:4px 6px;text-align:left;vertical-align:top}
th{background:#f6f8fa}td.n{text-align:right;font-variant-numeric:tabular-nums}
.b-critical{background:#ffd7d5}.b-high{background:#ffe3c2}.b-medium{background:#fff5c2}
.b-low{background:#e6f4ea}.b-info{background:#eef1f4}
code{font:12px ui-monospace,Menlo,monospace}details summary{cursor:pointer}
.muted{color:#57606a}ul{margin:4px 0 4px 18px;padding:0}
@media (prefers-color-scheme: dark){body{background:#0d1117;color:#e6edf3}
th{background:#161b22}th,td{border-color:#30363d}.muted{color:#8b949e}
.b-critical{background:#5c1a1a}.b-high{background:#5a3412}.b-medium{background:#4d4210}
.b-low{background:#123d22}.b-info{background:#21262d}}
"""


def _e(x: Any) -> str:
    return html.escape(str(x if x is not None else ""), quote=True)


def render_html(doc: dict[str, Any], top: int) -> str:
    s = doc["summary"]
    h = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
         "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
         "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
         "style-src 'unsafe-inline'\">",
         "<title>Triage report</title><style>", _CSS, "</style></head><body>",
         "<h1>Triage report</h1>",
         f"<p>appsec-triage-bench {_e(doc['tool']['version'])}: {s['results']} results from "
         f"{len(doc['inputs'])} SARIF file(s) → <b>{s['issues']} issues</b> "
         f"({s['merged_results']} duplicate results merged, {s['multi_tool_issues']} issues "
         "reported by more than one tool).</p>"]
    b = s["baseline"]
    if b is not None:
        h.append(f"<p>Baseline <code>{_e(doc['settings']['baseline'])}</code>: "
                 f"<b>{b['new']} new</b>, {b['unchanged']} unchanged, {b['updated']} updated,"
                 f" {b['absent']} absent.</p>")
    else:
        h.append("<p>No baseline given: every issue is <code>new</code>.</p>")
    h.append("<p>" + _e(_gate_line(doc).replace("**", "").replace("`", "")) + "</p>")
    h.append("<h2>Issues by priority</h2><table><tr><th>priority</th><th>issues</th>"
             "<th>new</th></tr>")
    for bk in BUCKET_ORDER:
        new = sum(1 for i in doc["issues"] if i["priority"]["bucket"] == bk
                  and i["baseline_state"] == "new")
        h.append(f"<tr class=\"b-{bk}\"><td>{bk}</td><td class=n>{s['by_bucket'][bk]}</td>"
                 f"<td class=n>{new}</td></tr>")
    h.append("</table><h2>Inputs</h2><table><tr><th>file</th><th>tools</th><th>results</th>"
             "<th>sha256</th></tr>")
    for x in doc["inputs"]:
        h.append(f"<tr><td>{_e(x['path'])}</td><td>{_e(', '.join(x['tools']))}</td>"
                 f"<td class=n>{x['results']}</td><td><code>{_e(x['sha256'][:12])}</code>"
                 "</td></tr>")
    h.append("</table>")
    undecided = [i for i in doc["issues"] if not i["decision"]]
    h.append(f"<h2>Top issues ({min(top, len(undecided))} of {len(undecided)} undecided)"
             "</h2><table><tr><th>id</th><th>priority</th><th>FP</th><th>state</th>"
             "<th>tools</th><th>rule</th><th>location</th><th>details</th></tr>")
    for i in undecided[:top]:
        pr = "".join(f"<li>{_e(r['text'])} ({r['effect']:+g})</li>"
                     for r in i["priority"]["reasons"])
        fr = "".join(f"<li>{_e(r['text'])} ({r['effect']:+g})</li>"
                     for r in i["fp_likelihood"]["reasons"])
        mem = "".join(f"<li>{_e(m['tool'])} <code>{_e(m['rule_id'])}</code> "
                      f"{_e(m['uri'])}:{_e(m['start_line'])}: {_e(_clip(m['message'], 300))}"
                      "</li>" for m in i["members"])
        h.append(
            f"<tr class=\"b-{_e(i['priority']['bucket'])}\"><td>{_e(i['issue_id'])}</td>"
            f"<td>{_e(i['priority']['bucket'])} {i['priority']['score']:g}</td>"
            f"<td class=n>{i['fp_likelihood']['score']:.2f}</td>"
            f"<td>{_e(i['baseline_state'])}</td><td>{_e(', '.join(i['tools']))}</td>"
            f"<td><code>{_e(i['rule']['id'])}</code></td><td><code>{_e(_loc(i))}</code></td>"
            f"<td><details><summary>{_e(_clip(i['message'], 120))}</summary>"
            f"<p class=muted>priority</p><ul>{pr}</ul><p class=muted>FP likelihood "
            f"(log-odds)</p><ul>{fr}</ul><p class=muted>results</p><ul>{mem}</ul>"
            "</details></td></tr>")
    h.append("</table>")
    decided = [i for i in doc["issues"] if i["decision"]]
    if decided:
        h.append(f"<h2>Decided ({len(decided)}, not counted by the gate)</h2><table><tr>"
                 "<th>id</th><th>decision</th><th>reason</th><th>rule</th><th>location</th>"
                 "</tr>")
        for i in decided:
            h.append(f"<tr><td>{_e(i['issue_id'])}</td><td>{_e(i['decision']['status'])}</td>"
                     f"<td>{_e(i['decision']['reason'])}</td><td><code>{_e(i['rule']['id'])}"
                     f"</code></td><td><code>{_e(_loc(i))}</code></td></tr>")
        h.append("</table>")
    if doc["absent"]:
        h.append(f"<h2>Absent since the baseline ({len(doc['absent'])})</h2><table><tr>"
                 "<th>baseline id</th><th>rule</th><th>location</th></tr>")
        for a in doc["absent"][:top]:
            rule, loc = a.get("rule") or {}, a.get("location") or {}
            h.append(f"<tr><td>{_e(a.get('issue_id'))}</td><td>{_e(rule.get('tool'))}: "
                     f"<code>{_e(rule.get('id'))}</code></td><td><code>{_e(loc.get('uri'))}:"
                     f"{_e(loc.get('start_line'))}</code></td></tr>")
        h.append("</table>")
    if doc["warnings"]:
        h.append("<h2>Warnings</h2><ul>" + "".join(f"<li>{_e(w)}</li>" for w in doc["warnings"])
                 + "</ul>")
    h.append("<p class=muted>Priority: tool severity, raised for agreement between tools, "
             "data flow, a known fix or a KEV entry, scaled down by the FP likelihood. FP "
             "likelihood is a hand-weighted heuristic, not a trained model. Full data: "
             "triage.json.</p></body></html>\n")
    return "\n".join(h)
