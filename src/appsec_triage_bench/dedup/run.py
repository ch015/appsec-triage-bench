"""`atb t1 prepare` and `atb t1 run`: T1 de-duplication on constructed ground truth.

prepare: writes three trees (base, temporal revision, composite) into the data cache in
the dataset's own layout, plus ``<out>/temporal.record.json`` and
``<out>/composite.record.json``. Scan each tree with ``atb scan --tree``.

run: reads the SARIF of each tree, builds gold from the records (never from a baseline's
rule), runs dd-* methods and writes results/<run_id>/{results.json,report.md}.

Three evaluations, reported separately:
* cross-tool (original files): gold = (test case, category). This is the circular sanity
  check of DESIGN §5.2a (gold rule ≈ dd-loc-cwe); it is never used for RQ1 claims.
* composite: two cases share a file; gold = (original case, category).
* temporal: base → revision tracking with gold states {matched, new, absent} and
  Fingerprint Stability per perturbation kind.
"""

from __future__ import annotations

import re
import shutil
from collections import defaultdict
from pathlib import Path
from typing import Any

from .. import __version__
from ..cwe import CategoryMap
from ..gold.benchmark import label_findings
from ..manifest import display_path
from ..model import Finding
from ..normalize.sarif import normalize_file
from ..util import read_json, read_yaml, sha256_file, sha256_text, write_json
from .core import METHODS, cluster, cluster_metrics, fingerprints, stem, track, tracking_metrics
from .perturb import composite, temporal


def _tree_hash(files: dict[str, str]) -> str:
    return sha256_text("".join(f"{n}\0{sha256_text(t)}\n" for n, t in sorted(files.items())))


def prepare(ds, out_dir: str, data_dir: str, seed: int) -> dict[str, Any]:
    from ..pipeline import load_dataset  # noqa: F401  (ds is already loaded by caller)

    base = {n: p.read_text(encoding="utf-8") for n, p in ds.case_files.items()}
    cats = {n: c.category for n, c in ds.cases.items()}
    rev, rev_rec = temporal(base, cats, seed)
    comp, comp_rec = composite(base, cats, seed)
    rel = ds.spec["layout"]["testcode_dir"]
    root = Path(data_dir) / "cache" / "t1" / ds.spec["name"] / f"seed-{seed}"
    trees = {}
    for kind, files in (("base", base), ("revision", rev), ("composite", comp)):
        t = root / kind
        if t.exists():
            shutil.rmtree(t)
        (t / rel).mkdir(parents=True)
        for n, text in files.items():
            (t / rel / f"{n}.java").write_text(text, encoding="utf-8")
        # Support files (helpers, build file) as in the T3 scan tree, so tools that
        # resolve types (CodeQL) see the project. They are not scored.
        st = ds.spec.get("scan_tree") or {}
        for extra in st.get("extra_dirs", []):
            shutil.copytree(ds.root / extra, t / extra)
        for extra in st.get("extra_files", []):
            (t / extra).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ds.root / extra, t / extra)
        trees[kind] = {"tree": str(t), "files": len(files), "sha256": _tree_hash(files)}
    out = Path(out_dir)
    rev_rec.update(dataset=ds.spec["name"], tree_sha256=trees["revision"]["sha256"],
                   base_tree_sha256=trees["base"]["sha256"])
    comp_rec.update(dataset=ds.spec["name"], tree_sha256=trees["composite"]["sha256"])
    write_json(out / "temporal.record.json", rev_rec)
    write_json(out / "composite.record.json", comp_rec)
    return trees


def _load(paths: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for p in paths:
        fs, _ = normalize_file(p, start_index=len(out))
        out += fs
    return out


def _line_getter(trees: dict[str, dict[str, str]]):
    def get(kind: str):
        def line_of(f: Finding) -> str | None:
            text = trees[kind].get(stem(f.uri) or "")
            if text is None or not f.start_line:
                return None
            lines = text.split("\n")
            return lines[f.start_line - 1] if f.start_line <= len(lines) else None
        return line_of
    return get


def run(experiment_path: str, results_dir: str = "results", *, data_dir: str | None = None
        ) -> dict[str, Any]:
    from ..pipeline import load_dataset

    exp = read_yaml(experiment_path)
    data_dir = data_dir or exp.get("data_dir", "data")
    ds = load_dataset(exp["dataset"], data_dir)
    cmap = CategoryMap.load(exp["cwe_map"])
    window = int(exp.get("window", 5))
    methods = exp.get("methods", list(METHODS))
    pattern = ds.spec["layout"]["test_name_pattern"]
    base = {n: p.read_text(encoding="utf-8") for n, p in ds.case_files.items()}
    cats = {n: c.category for n, c in ds.cases.items()}
    t_rec = read_json(exp["temporal"]["record"])
    c_rec = read_json(exp["composite"]["record"])
    rev, rev_check = temporal(base, cats, int(t_rec["seed"]))
    comp, comp_check = composite(base, cats, int(c_rec["seed"]))
    if _tree_hash(rev) != t_rec["tree_sha256"] or _tree_hash(comp) != c_rec["tree_sha256"]:
        raise ValueError("perturbation records do not match the regenerated trees "
                         "(dataset or code changed); run `atb t1 prepare` again")
    lines = _line_getter({"base": base, "revision": rev, "composite": comp})
    all_paths = (exp["cross_tool"]["sarif"] + exp["composite"]["sarif"]
                 + [exp["temporal"]["base_sarif"], exp["temporal"]["revision_sarif"]])
    for p in all_paths:
        if not Path(p).is_file():
            raise FileNotFoundError(f"SARIF '{display_path(p)}' not found; scan the T1 trees "
                                    "first (README: T1)")
    results: dict[str, Any] = {"schema": "atb-t1-results/0.2", "package_version": __version__,
                               "experiment": {"id": exp["id"],
                                              "path": display_path(experiment_path)},
                               "window": window, "methods": methods}

    # -- cross-tool sanity check on the original files
    ct = _load(exp["cross_tool"]["sarif"])
    labels = {g["finding_id"]: g for g in label_findings(ct, ds.cases, pattern, cmap)}
    scored = [f for f in ct if labels[f.finding_id]["label"] in ("TP", "FP")]
    gold = {f.finding_id: f"{labels[f.finding_id]['test_case']}|"
                          f"{labels[f.finding_id]['category']}" for f in scored}
    tp = {f.finding_id for f in scored if labels[f.finding_id]["label"] == "TP"}
    fps = fingerprints(ct, lines("base"))
    results["cross_tool"] = {
        "note": "circular sanity check (gold rule ≈ dd-loc-cwe); not used for RQ1",
        "tools": sorted({f.tool for f in ct}), "findings": len(ct), "scored": len(scored),
        "methods": {m: cluster_metrics(cluster(m, scored, fps, window), gold, tp)
                    for m in methods}}

    # -- composite set
    cf = _load(exp["composite"]["sarif"])
    parts = c_rec["files"]
    comp_findings, comp_gold, comp_tp = [], {}, set()
    for f in cf:
        file_case = stem(f.uri)
        info = parts.get(file_case or "")
        if info is None or not f.start_line:
            continue
        for start, end, case, _offset in info["parts"]:
            if start <= f.start_line <= end:
                case_cat = ds.cases[case]
                if f.kind == "fail" and cmap.matches(case_cat.category, f.cwe):
                    comp_findings.append(f)
                    comp_gold[f.finding_id] = f"{case}|{case_cat.category}"
                    if case_cat.real:
                        comp_tp.add(f.finding_id)
                break
    fps_c = fingerprints(cf, lines("composite"))
    results["composite"] = {
        "files": len(parts), "findings": len(cf), "scored": len(comp_findings),
        "methods": {m: cluster_metrics(cluster(m, comp_findings, fps_c, window), comp_gold,
                                       comp_tp) for m in methods}}

    # -- temporal tracking
    bf = _load([exp["temporal"]["base_sarif"]])
    rf = _load([exp["temporal"]["revision_sarif"]])
    rf = [f for f in rf]  # ids are F… per file; make them distinct from base
    for f in rf:
        f.finding_id = "R" + f.finding_id
    cases_rec = t_rec["cases"]
    gold_pairs: dict[str, str] = {}
    by_key: dict[tuple, list[Finding]] = defaultdict(list)
    for f in sorted(bf, key=lambda x: x.finding_id):
        by_key[(f.tool, f.rule_id, stem(f.uri))].append(f)
    used: set[str] = set()
    op_of_pair: dict[str, str] = {}
    for g in sorted(rf, key=lambda x: x.finding_id):
        case = stem(g.uri) or ""
        rec = cases_rec.get(case)
        if rec is None or rec["removed"]:
            continue
        if any(s <= (g.start_line or 0) <= e for s, e, _ in rec["new_ranges"]):
            continue  # gold: new
        lm = {int(k): v for k, v in rec["line_map"].items()}
        for f in by_key.get((g.tool, g.rule_id, case), []):
            if f.finding_id in used or not f.start_line:
                continue
            if lm.get(f.start_line, f.start_line) == g.start_line:
                gold_pairs[g.finding_id] = f.finding_id
                op_of_pair[g.finding_id] = rec["op"]
                used.add(f.finding_id)
                break
    fb = fingerprints(bf, lines("base"))
    fr = fingerprints(rf, lines("revision"))
    track_res = {}
    op_of_case = {c: r["op"] for c, r in cases_rec.items()}
    for m in methods:
        pred = track(m, bf, rf, fb, fr, window)
        res = tracking_metrics(pred, gold_pairs, [f.finding_id for f in bf],
                               [f.finding_id for f in rf])
        # Tracking Accuracy per perturbation kind (m-06; DoD of v0.2 and H1a's subset).
        by_op_ta: dict[str, Any] = {}
        for op in sorted(set(op_of_case.values())):
            b_ids = [f.finding_id for f in bf if op_of_case.get(stem(f.uri) or "") == op]
            r_ids = [f.finding_id for f in rf if op_of_case.get(stem(f.uri) or "") == op]
            sub_gold = {k: v for k, v in gold_pairs.items() if k in set(r_ids)}
            sub_pred = {k: v for k, v in pred.items() if k in set(r_ids) and v in set(b_ids)}
            by_op_ta[op] = {k: v for k, v in tracking_metrics(sub_pred, sub_gold, b_ids,
                                                              r_ids).items()
                            if k in ("pair_accuracy", "state_accuracy", "items")}
        res["by_op"] = by_op_ta
        track_res[m] = res
    stability: dict[str, Any] = {}
    by_op: dict[str, list[bool]] = defaultdict(list)
    for gid, fid in gold_pairs.items():
        by_op[op_of_pair[gid]].append(fb[fid] == fr[gid])
    for op, vals in sorted(by_op.items()):
        stability[op] = {"pairs": len(vals), "stable": sum(vals),
                         "S": sum(vals) / len(vals) if vals else None}
    # Overall stability: perturbations whose expected fingerprint behaviour is "kept"
    # (DESIGN §5.2b). rename-local is reported separately (tool-dependent), and cases where
    # a perturbation could not be applied ("none") are not scored (m-06).
    supplementary_ops = {"rename-local"}
    excluded_ops = {"remove-file", "none"}
    scored_ops = sorted(op for op in by_op if op not in supplementary_ops | excluded_ops)
    allv = [v for op in scored_ops for v in by_op[op]]
    results["temporal"] = {
        "base_findings": len(bf), "revision_findings": len(rf),
        "gold_matched": len(gold_pairs),
        "gold_new": len(rf) - len(gold_pairs), "gold_absent": len(bf) - len(gold_pairs),
        "ops": {op: sum(1 for r in cases_rec.values() if r["op"] == op)
                for op in sorted({r["op"] for r in cases_rec.values()})},
        "methods": track_res,
        "fingerprint_stability": {"fingerprint": "dd-fp key (native → partial → own)",
                                  "by_op": stability,
                                  "overall": sum(allv) / len(allv) if allv else None,
                                  "overall_ops": scored_ops,
                                  "supplementary": {op: stability[op] for op in
                                                    sorted(supplementary_ops & set(stability))}},
    }
    # run_id (m-10): code, dataset, experiment and the *normalised* findings, so a SARIF
    # whose bytes change without changing its findings (CodeQL artifact indices) keeps it.
    from ..pipeline import code_sha256, run_tier_of

    code_hash = code_sha256()
    findings_hash = sha256_text(repr([_norm_findings(fs) for fs in (ct, cf, bf, rf)]))
    run_id = f"{exp['id']}-" + sha256_text(chr(31).join(
        [__version__, code_hash, findings_hash,
         # settings only; inputs enter by content (findings, records), never by path
         repr((exp["id"], window, methods, sha256_file(exp["cwe_map"]))),
         sha256_file(exp["temporal"]["record"]), sha256_file(exp["composite"]["record"]),
         repr(sorted(ds.verified["files"].items()))]))[:12]
    tier = run_tier_of([{"path": p} for p in all_paths])  # V-02: from scan records
    results["run_id"] = run_id
    results["tier"] = tier
    results["normalised_findings_sha256"] = findings_hash
    out = Path(results_dir) / run_id
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    write_json(out / "results.json", results)
    (out / "report.md").write_text(render(results), encoding="utf-8")
    write_json(out / "manifest.json", _manifest(run_id, code_hash, findings_hash, tier, ds,
                                                {display_path(p): sha256_file(p)
                                                 for p in [experiment_path, *all_paths]}))
    from ..pipeline import _write_publishable

    _write_publishable(out, tier)
    return results


def _norm_findings(fs: list[Finding]) -> list[tuple]:
    return sorted((f.tool, f.rule_id or "", f.uri or "", f.start_line or 0, f.start_col or 0,
                   tuple(f.cwe), f.kind) for f in fs)


def _manifest(run_id: str, code_hash: str, findings_hash: str, tier: str, ds,
              inputs: dict[str, str]) -> dict[str, Any]:
    import platform
    import sys
    from datetime import UTC, datetime

    from ..manifest import _git, installed_distributions

    return {"schema": "atb-t1-manifest/0.2", "run_id": run_id, "tier": tier,
            "package_version": __version__, "code_sha256": code_hash,
            "normalised_findings_sha256": findings_hash,
            "created_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "git": _git(), "python": sys.version.split()[0],
            "platform": {"system": platform.system(), "machine": platform.machine()},
            "dependencies": installed_distributions(),
            "inputs_sha256": dict(sorted(inputs.items())),
            "dataset_verified": ds.verified}


def _f(v: Any) -> str:
    return "N/A" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v))


def render(r: dict[str, Any]) -> str:
    lines = [f"# T1 de-duplication: {r['experiment']['id']}", ""]
    if r.get("tier") == "local":
        lines += ["> **LOCAL TIER**: inputs include local-tier tool output (e.g. CodeQL). Do "
                  "not publish these results (DESIGN §4.5-5).", ""]
    lines += [f"- run_id: `{r['run_id']}`, line window {r['window']}", ""]
    for key, title in (("composite", "Composite set (two cases per file)"),
                       ("cross_tool", "Cross-tool on original files (sanity check only)")):
        sec = r[key]
        lines += [f"## {title}", "",
                  f"scored findings: {sec['scored']}"
                  + (f", tools: {', '.join(sec['tools'])}" if "tools" in sec else ""), "",
                  "| method | B³ F1 | pairwise F1 | ARI | over-merge rate | TP masking | "
                  "reduction (gold) |", "|---|---|---|---|---|---|---|"]
        for m, v in sec["methods"].items():
            lines.append(f"| {m} | {_f(v['B3_F1'])} | {_f(v['pairwise_F1'])} | {_f(v['ARI'])} | "
                         f"{_f(v['over_merge_rate'])} | {_f(v['tp_masking_clusters'])} | "
                         f"{_f(v['reduction_ratio'])} ({_f(v['reduction_ratio_gold'])}) |")
        lines.append("")
    t = r["temporal"]
    lines += ["## Temporal tracking (base → perturbed revision)", "",
              f"gold: matched {t['gold_matched']}, new {t['gold_new']}, absent {t['gold_absent']}"
              f"; perturbations per case: {t['ops']}", "",
              "| method | Tracking Accuracy (pair) | state accuracy |", "|---|---|---|"]
    for m, v in t["methods"].items():
        lines.append(f"| {m} | {_f(v['pair_accuracy'])} | {_f(v['state_accuracy'])} |")
    ops = sorted({op for v in t["methods"].values() for op in v.get("by_op", {})})
    if ops:
        lines += ["", "Tracking Accuracy (pair) by perturbation:", "",
                  "| method | " + " | ".join(ops) + " |", "|---|" + "---|" * len(ops)]
        for m, v in t["methods"].items():
            lines.append(f"| {m} | " + " | ".join(
                _f(v["by_op"].get(op, {}).get("pair_accuracy")) for op in ops) + " |")
    fs = t["fingerprint_stability"]
    lines += ["", f"Fingerprint Stability ({fs['fingerprint']}): overall {_f(fs['overall'])} "
              f"over {', '.join(fs.get('overall_ops', []))}; rename-local reported separately "
              "(tool-dependent, DESIGN §5.2b)", "",
              "| perturbation | pairs | S |", "|---|---|---|"]
    for op, v in fs["by_op"].items():
        lines.append(f"| {op} | {v['pairs']} | {_f(v['S'])} |")
    return "\n".join(lines) + "\n"


__all__ = ["prepare", "run", "re"]
