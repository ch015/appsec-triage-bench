"""`atb run`: normalise → gold → sanitise → split → triage → score → report.

Everything in ``results.json`` and ``report.md`` is a deterministic function of the
inputs (experiment file, specs, SARIF, verified dataset, package version). Wall-clock
time, platform and git state go only into ``manifest.json`` (DESIGN §9.3, §9.4).
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .cwe import CategoryMap, CweGraph
from .datasets.fetch import dataset_root, load_spec, verify
from .export.public_profile import load_profile, residue, to_public
from .gold.benchmark import BenchCase, label_findings, read_expected_results
from .manifest import build_manifest
from .model import Finding, require_valid
from .normalize.sarif import normalize_file
from .report import render_markdown
from .sanitize.java import SanitizeSpec, sanitize_cases
from .scoring import fp as fpm
from .scoring import stats
from .split.groups import GroupSpec, split_cases
from .triagers.rule import CodeView, Example, make
from .util import read_json, read_yaml, sha256_file, sha256_text, write_json, write_jsonl

CI_METRICS = ("FPRR", "TPLR", "J", "MCC", "precision_keep")


@dataclass
class Dataset:
    spec: dict[str, Any]
    spec_path: str
    root: Path
    cases: dict[str, BenchCase]
    case_files: dict[str, Path]
    verified: dict[str, Any]


def load_dataset(spec_path: str, data_dir: str = "data") -> Dataset:
    spec = load_spec(spec_path)
    root = dataset_root(spec, data_dir)
    if not root.exists():
        raise FileNotFoundError(f"{root} not found; run `atb fetch {spec_path}` first")
    verified = verify(spec, root)
    layout = spec["layout"]
    cases = read_expected_results(root / layout["expected_results"])
    pattern = re.compile(layout["test_name_pattern"])
    case_files = {p.stem: p for p in sorted((root / layout["testcode_dir"]).glob("*.java"))
                  if pattern.fullmatch(p.stem)}
    missing = sorted(set(cases) - set(case_files))
    if missing:
        raise ValueError(f"{len(missing)} test cases have no source file, e.g. {missing[:3]}")
    return Dataset(spec, spec_path, root, cases, case_files, verified)


def code_sha256() -> str:
    """Hash of this package's Python sources and bundled schemas (part of run_id)."""
    pkg = Path(__file__).resolve().parent
    files = sorted(p for p in pkg.rglob("*") if p.suffix in (".py", ".json") and p.is_file())
    return sha256_text("".join(f"{p.relative_to(pkg).as_posix()}\0{sha256_file(p)}\n"
                               for p in files))


def _run_id(exp_id: str, parts: list[str]) -> str:
    return f"{exp_id}-{sha256_text(chr(31).join(parts))[:12]}"


def run(experiment_path: str, results_dir: str = "results", *, argv: list[str] | None = None
        ) -> dict[str, Any]:
    exp = read_yaml(experiment_path)
    data_dir = exp.get("data_dir", "data")
    ds = load_dataset(exp["dataset"], data_dir)
    layout = ds.spec["layout"]

    # Hashes of every input that determines the output → run_id.
    spec_files = [experiment_path, exp["dataset"], exp["sanitize"], exp["groups"], exp["cwe_map"],
                  exp.get("public_profile", "specs/sarif/public-profile.yaml")]
    sarif_paths = [s["path"] for s in exp["sarif"]]
    input_hashes = {p: sha256_file(p) for p in spec_files + sarif_paths}
    if exp.get("sarif_schema") and Path(exp["sarif_schema"]).exists():
        input_hashes[exp["sarif_schema"]] = sha256_file(exp["sarif_schema"])
    code_hash = code_sha256()
    run_id = _run_id(exp["id"], [__version__, code_hash, *(f"{k}={v}" for k, v in
                                               sorted(input_hashes.items())),
                                 sha256_text(repr(sorted(ds.verified["files"].items())))])
    out = Path(results_dir) / run_id
    out.mkdir(parents=True, exist_ok=True)

    # 1. normalise
    findings: list[Finding] = []
    norm_stats = {}
    for s in exp["sarif"]:
        fs, st = normalize_file(s["path"], tier=s.get("tier", "public"),
                                start_index=len(findings), schema_path=exp.get("sarif_schema"))
        findings += fs
        norm_stats[s["path"]] = st
    for f in findings:
        require_valid(f.to_dict(), "finding.schema.json")
    write_jsonl(out / "findings.jsonl", (f.to_dict() for f in findings))

    # 2. sanitise (label-free code view) and clue detection
    categories = sorted({c.category for c in ds.cases.values()})
    san_spec = SanitizeSpec.load(exp["sanitize"], test_name_pattern=layout["test_name_pattern"],
                                 categories=categories)
    san = sanitize_cases(ds.case_files, out / "sanitized", san_spec)
    sanitized_src = {n: (out / "sanitized" / rel).read_text(encoding="utf-8")
                     for n, rel in san.files.items()}

    # 3. gold
    cwe_map = CategoryMap.load(exp["cwe_map"])
    graph = CweGraph.from_xml(exp["cwe_xml"]) if exp.get("cwe_xml") else None
    gold = label_findings(findings, ds.cases, layout["test_name_pattern"], cwe_map, graph,
                          alias=san.alias)
    for g in gold:
        require_valid(g, "gold.schema.json")
    write_jsonl(out / "gold.jsonl", gold)

    # 4. split (on sanitised sources only)
    group_spec = GroupSpec.from_dict(read_yaml(exp["groups"]))
    sp = exp.get("split", {})
    split = split_cases(sanitized_src, {n: c.category for n, c in ds.cases.items()}, group_spec,
                        seed=int(sp.get("seed", 0)),
                        dev_fraction=float(sp.get("dev_fraction", 0.5)),
                        near_dup_threshold=float(sp.get("near_dup_threshold", 0.9)))
    write_json(out / "split.json", split)

    # 5. examples
    label_of = {g["finding_id"]: g for g in gold}
    dev: list[Example] = []
    test: list[Example] = []
    test_cluster: dict[str, str] = {}
    label_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for f in findings:
        g = label_of[f.finding_id]
        name = g["test_case"]
        side = split["cases"][name]["split"] if name in split["cases"] else "none"
        label_counts[side][g["label"]] += 1
        if g["label"] not in ("TP", "FP"):
            continue
        view = CodeView(sanitized_src[name], split["cases"][name]["signature"])
        ex = Example(f, view, 1 if g["label"] == "TP" else 0)
        if side == "dev":
            dev.append(ex)
        else:
            test.append(ex)
            test_cluster[f.finding_id] = split["cases"][name]["group"]
    clusters = sorted(set(test_cluster.values()))
    st_cfg = exp.get("statistics", {})
    b_iter = int(st_cfg.get("bootstrap_iterations", 10000))
    p_iter = int(st_cfg.get("permutation_iterations", 10000))
    seed = int(st_cfg.get("seed", 0))
    taus = [float(t) for t in exp.get("constrained_tau", [0.01, 0.05])]
    min_cat = int(exp.get("min_per_category", 20))

    # 6. triage + score
    results_methods: dict[str, Any] = {}
    per_cluster: dict[str, list[dict[str, int]]] = {}
    (out / "decisions").mkdir(exist_ok=True)
    for m_cfg in exp["methods"]:
        method = make(m_cfg["id"], m_cfg.get("params"))
        method.fit(dev)
        dec_test = [method.decide(e) for e in test]
        dec_dev = [method.decide(e) for e in dev]
        for d in dec_test:
            require_valid(d, "decision.schema.json")
        write_jsonl(out / "decisions" / f"{method.id}.jsonl", dec_test)
        lab = {e.finding.finding_id: ("TP" if e.y else "FP") for e in test}
        total = fpm.counts((lab[d["finding_id"]], d["decision"]) for d in dec_test)
        cc = {c: dict.fromkeys(fpm.COUNT_KEYS, 0) for c in clusters}
        for d in dec_test:
            one = fpm.counts([(lab[d["finding_id"]], d["decision"])])
            cid = test_cluster[d["finding_id"]]
            cc[cid] = fpm.add_counts(cc[cid], one)
        per_cluster[method.id] = [cc[c] for c in clusters]
        ci = {name: stats.bootstrap_ci(per_cluster[method.id], stats.metric_fn(name),
                                       iterations=b_iter, seed=seed) for name in CI_METRICS}
        # per category (macro)
        cat_of = {e.finding.finding_id: label_of[e.finding.finding_id]["category"] for e in test}
        by_cat: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for d in dec_test:
            by_cat[cat_of[d["finding_id"]]].append((lab[d["finding_id"]], d["decision"]))
        per_cat = {c: fpm.metrics(fpm.counts(v)) for c, v in sorted(by_cat.items())}
        included = [c for c, m in per_cat.items() if m["n_tp"] >= min_cat and m["n_fp"] >= min_cat]
        macro = {k: (sum(per_cat[c][k] for c in included) / len(included) if included else None)
                 for k in ("FPRR", "TPLR", "J")}
        entry: dict[str, Any] = {
            "params": method.params(), "outputs_probability": method.outputs_probability,
            "test": fpm.metrics(total), "ci95": ci,
            "macro": {**macro, "categories_included": included,
                      "categories_insufficient": sorted(set(per_cat) - set(included)),
                      "min_tp_and_fp_per_category": min_cat},
            "per_category": per_cat,
        }
        if method.outputs_probability:
            rows_t = [(d["p_tp"], 1 if lab[d["finding_id"]] == "TP" else 0) for d in dec_test]
            rows_d = [(d["p_tp"], e.y) for d, e in zip(dec_dev, dev, strict=True)]
            entry["brier"] = fpm.brier(rows_t)
            entry["ece"] = fpm.ece(rows_t)
            entry["constrained_fprr"] = [fpm.constrained_fprr(rows_d, rows_t, t) for t in taus]
        else:
            entry["brier"] = entry["ece"] = None
            entry["constrained_fprr"] = None
        results_methods[method.id] = entry

    comparisons = []
    metric_name = st_cfg.get("metric_for_tests", "J")
    for a, b in exp.get("comparisons", []):
        fn = stats.metric_fn(metric_name)
        diff = stats.paired_bootstrap_diff(per_cluster[a], per_cluster[b], fn,
                                           iterations=b_iter, seed=seed)
        perm = stats.paired_permutation(per_cluster[a], per_cluster[b], fn,
                                        iterations=p_iter, seed=seed)
        comparisons.append({"a": a, "b": b, "metric": metric_name, "bootstrap": diff,
                            "permutation": perm})
    adj = stats.holm({f"{c['a']} vs {c['b']}": c["permutation"]["p_value"] for c in comparisons})
    for c in comparisons:
        c["p_holm"] = adj[f"{c['a']} vs {c['b']}"]

    # 7. public profile export + residue check
    public: dict[str, Any] = {}
    if exp.get("export_public", False):
        profile = load_profile(exp.get("public_profile"))
        originals = [p.read_text(encoding="utf-8") for p in ds.case_files.values()]
        for s in exp["sarif"]:
            pub = to_public(read_json(s["path"]), profile)
            target = out / "public" / (Path(s["path"]).stem + ".public.sarif")
            write_json(target, pub)
            public[s["path"]] = {"file": target.relative_to(out).as_posix(),
                                 "residue": residue(pub, originals, int(profile["residue_ngram"]))}

    results = {
        "schema": "atb-results/0.1",
        "run_id": run_id,
        "package_version": __version__,
        "code_sha256": code_hash,
        "experiment": {"id": exp["id"], "path": experiment_path},
        "dataset": {"name": ds.spec["name"], "spec": ds.spec_path,
                    "cases": len(ds.cases), "verified": ds.verified},
        "normalize": norm_stats,
        "sanitize": {"spec": san_spec.id, "rule_hits": san.rule_hits, "clues": san.clues,
                     "line_count_mismatches": san.line_mismatches,
                     "compile_check": "not performed in v0.1",
                     "before_after_scan_check": "not performed in v0.1"},
        "labels": {side: dict(sorted(c.items())) for side, c in sorted(label_counts.items())},
        "split": split["summary"],
        "scoring": {"dev_findings": len(dev), "test_findings": len(test),
                    "test_clusters": len(clusters), "cluster_unit": "template group (merged)",
                    "bootstrap_iterations": b_iter, "permutation_iterations": p_iter,
                    "seed": seed},
        "methods": results_methods,
        "comparisons": comparisons,
        "public_export": public,
    }
    write_json(out / "results.json", results)
    (out / "report.md").write_text(render_markdown(results), encoding="utf-8")
    write_json(out / "manifest.json", build_manifest(run_id, exp, input_hashes, ds.verified,
                                                     argv or []))
    return results
