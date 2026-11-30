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
    sc = r["scoring"]
    if r["phase"] == "test":
        where = (f"test split ({sc['test_findings']} findings, {sc['eval_clusters']} clusters), "
                 f"prereg sha256 `{r['prereg']['sha256'][:12]}…`")
        title = "test split"
    else:
        where = (f"dev split only, group {sc['dev_cv_folds']}-fold cross-validation, out-of-fold "
                 f"({sc['dev_findings']} findings, {sc['eval_clusters']} clusters). "
                 "Test is not scored in this phase")
        title = f"dev, {sc['dev_cv_folds']}-fold group CV"
    lines = [
        f"# Results: {r['experiment']['id']} (phase: {r['phase']})",
        "",
    ]
    if r.get("tier") == "local":
        lines += ["> **LOCAL TIER**: this run uses local-tier tool output. Do not publish these "
                  "results (DESIGN §4.5-5).", ""]
    lines += [
        f"- run_id: `{r['run_id']}` (package {r['package_version']})",
        f"- dataset: {r['dataset']['name']} ({r['dataset']['cases']} test cases, "
        "checksums verified)",
        f"- evaluated on: {where}",
        f"- 95% CI: cluster bootstrap, {sc['bootstrap_iterations']} resamples, seed {sc['seed']}",
    ]
    if any(e["ci95"]["J"]["unstable"] for e in r["methods"].values()):
        lines.append("- **CI unstable**: fewer than 30 clusters (DESIGN §6.5)")
    lines += [
        "",
        f"## T3 false-positive judgement ({title})",
        "",
        "| method | FPRR | TPLR | J | J 95% CI | MCC | Precision@keep | Brier | ECE |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for mid, e in r["methods"].items():
        t = e["metrics"]
        lines.append(
            f"| {mid} | {_f(t['FPRR'])} | {_f(t['TPLR'])} | {_f(t['J'])} | {_ci(e, 'J')} | "
            f"{_f(t['MCC'])} | {_f(t['precision_keep'])} | {_f(e['brier'])} | {_f(e['ece'])} |")
    lines += ["", "TPLR is the safety metric: always read it next to FPRR.", ""]
    leak = r["leakage"]
    nn = leak["nn_label_transfer"]
    lines += [
        "## Leakage floor (J without any tool signal)",
        "",
        "| control | J | FPRR | TPLR |",
        "|---|---|---|---|",
    ]
    for mid, v in leak["null_tool"].items():
        note = f" ({v['note']})" if v.get("note") else ""
        lines.append(f"| null tool + {mid}{note} | {_f(v['J'])} | {_f(v['FPRR'])} | "
                     f"{_f(v['TPLR'])} |")
    lines.append(f"| nearest-neighbour label transfer (per test case) | {_f(nn['J'])} | "
                 f"{_f(nn['FPRR'])} | {_f(nn['TPLR'])} |")
    lines += ["", "A method's J above is only informative by how far it exceeds its floor.", ""]
    rk = r.get("ranking")
    if rk:
        lines += ["## T2 prioritisation (same findings; relevance: TP = 1, FP = 0)", "",
                  "| method | nDCG@10 | nDCG@50 | nDCG@10% | AP | Recall@10% | Effort@Recall80 |",
                  "|---|---|---|---|---|---|---|"]
        for mid, v in rk.items():
            if not isinstance(v, dict):
                continue
            lines.append(f"| {mid} | {_f(v.get('nDCG@10'))} | {_f(v.get('nDCG@50'))} | "
                         f"{_f(v.get('nDCG@10%'))} | {_f(v.get('AP'))} | "
                         f"{_f(v.get('Recall@10%'))} | {_f(v.get('Effort@Recall80'))} |")
        lines += ["", "rk-random and tied scores: mean over seeded random orders of tied items.",
                  ""]
    rows = [(mid, c) for mid, e in r["methods"].items() for c in (e["constrained_fprr"] or [])]
    if rows:
        lines += ["## Constrained FPRR (threshold chosen on training data)", "",
                  "| method | tau | FPRR | TPLR | TPLR upper 95% |",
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
        f"- string literals changed by string rules: {s['changed_string_literals']['distinct']} "
        f"distinct, {s['changed_string_literals']['total']} total (listed in results.json)",
        f"- line-count mismatches after sanitising: {len(s['line_count_mismatches'])}",
        f"- compile check / before-after scan check: {s['compile_check']}",
        f"- groups: {sp['base_groups']} extracted, {sp['groups_after_merge']} after near-duplicate "
        f"merge (threshold {sp['near_dup_threshold']}); dev/test cases {sp['cases']}, "
        f"near-duplicate pairs crossing split: {sp['near_dup_pairs_crossing_split']}",
    ]
    if sp.get("max_tp_rate_gap") is not None:
        lines.append(f"- largest per-category dev/test TP-rate gap: {_f(sp['max_tp_rate_gap'])}")
    for path, info in r["public_export"].items():
        if "skipped" in info:
            lines.append(f"- public SARIF profile for `{path}`: {info['skipped']}")
            continue
        lines.append(f"- public SARIF profile for `{path}`: residue {info['residue']['hits']} "
                     f"{info['residue']['ngram']}-grams over {info['residue']['source_files']} "
                     "source files")
    return "\n".join(lines) + "\n"
