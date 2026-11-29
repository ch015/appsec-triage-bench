"""Markdown rendering of ``results.json`` (deterministic)."""

from __future__ import annotations

from typing import Any


def _f(v: Any, digits: int = 3) -> str:
    if v is None:
        return "N/A"
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def _ci(entry: dict[str, Any], name: str) -> str:
    c = entry["ci95"][name]
    if c["lo"] is None:
        return "N/A"
    return f"[{c['lo']:.3f}, {c['hi']:.3f}]"


def render_markdown(r: dict[str, Any]) -> str:
    lines = [
        f"# Results: {r['experiment']['id']}",
        "",
        f"- run_id: `{r['run_id']}` (package {r['package_version']})",
        f"- dataset: {r['dataset']['name']} ({r['dataset']['cases']} test cases, "
        "checksums verified)",
        f"- scored findings: dev {r['scoring']['dev_findings']}, "
        f"test {r['scoring']['test_findings']} in {r['scoring']['test_clusters']} test clusters",
        f"- 95% CI: cluster bootstrap, {r['scoring']['bootstrap_iterations']} resamples, "
        f"seed {r['scoring']['seed']}",
    ]
    unstable = any(e["ci95"]["J"]["unstable"] for e in r["methods"].values())
    if unstable:
        lines.append("- **CI unstable**: fewer than 30 test clusters (DESIGN §6.5)")
    lines += [
        "",
        "## T3 false-positive judgement (test split)",
        "",
        "| method | FPRR | TPLR | J | J 95% CI | MCC | Precision@keep | Brier | ECE |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for mid, e in r["methods"].items():
        t = e["test"]
        lines.append(
            f"| {mid} | {_f(t['FPRR'])} | {_f(t['TPLR'])} | {_f(t['J'])} | {_ci(e, 'J')} | "
            f"{_f(t['MCC'])} | {_f(t['precision_keep'])} | {_f(e['brier'])} | {_f(e['ece'])} |")
    lines += ["", "TPLR is the safety metric: always read it next to FPRR.", ""]
    rows = [(mid, c) for mid, e in r["methods"].items() for c in (e["constrained_fprr"] or [])]
    if rows:
        lines += ["## Constrained FPRR (threshold chosen on dev)", "",
                  "| method | tau | test FPRR | test TPLR | TPLR upper 95% |",
                  "|---|---|---|---|---|"]
        for mid, c in rows:
            lines.append(f"| {mid} | {c['tau']} | {_f(c['test_FPRR'])} | {_f(c['test_TPLR'])} | "
                         f"{_f(c['test_TPLR_upper95'])} |")
        lines.append("")
    if r["comparisons"]:
        lines += ["## Paired comparisons (cluster level)", "",
                  "| A vs B | metric | diff | 95% CI | permutation p | Holm p |",
                  "|---|---|---|---|---|---|"]
        for c in r["comparisons"]:
            b = c["bootstrap"]
            ci = "N/A" if b["lo"] is None else f"[{b['lo']:.3f}, {b['hi']:.3f}]"
            lines.append(f"| {c['a']} vs {c['b']} | {c['metric']} | {_f(b['diff'])} | {ci} | "
                         f"{_f(c['permutation']['p_value'], 4)} | {_f(c['p_holm'], 4)} |")
        lines.append("")
    s = r["sanitize"]
    sp = r["split"]
    lines += [
        "## Data checks",
        "",
        f"- labels by split: {r['labels']}",
        f"- clue detection after sanitising: strict {s['clues']['strict_total']} "
        f"(must be 0), advisory {s['clues']['advisory_total']} {s['clues']['advisory']}",
        f"- line-count mismatches after sanitising: {len(s['line_count_mismatches'])}",
        f"- compile check / before-after scan check: {s['compile_check']}",
        f"- groups: {sp['base_groups']} extracted, {sp['groups_after_merge']} after near-duplicate "
        f"merge (threshold {sp['near_dup_threshold']}); dev/test cases {sp['cases']}, "
        f"near-duplicate pairs crossing split: {sp['near_dup_pairs_crossing_split']}",
    ]
    for path, info in r["public_export"].items():
        lines.append(f"- public SARIF profile for `{path}`: residue {info['residue']['hits']} "
                     f"{info['residue']['ngram']}-grams")
    return "\n".join(lines) + "\n"
