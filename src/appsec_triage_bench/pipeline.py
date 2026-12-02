"""`atb run`: normalise → gold → sanitise → split → triage → score → report.

Phases (I-05, DESIGN §2.1):

* ``dev`` (default): methods are evaluated by group k-fold cross-validation **inside the
  dev split**. Nothing is scored on test and no test decision is written. This is the
  phase for tuning, effect-size and variance estimates before preregistration.
* ``test``: methods are fit on dev and scored on test. Refused unless the experiment
  names a preregistration file (``prereg: {path, sha256}``) whose SHA-256 matches;
  that hash is written to results and manifest.

Every phase also runs the leakage controls (I-01): a *null-tool* control that strips
all tool signal from the findings, and nearest-neighbour label transfer over code
similarity. Their J is the floor that a method's J has to be read against.

Determinism (DESIGN §9.4): ``results.json`` and ``report.md`` depend only on input
*contents* (never on how a path was spelled, I-11) and not on the secret sanitising
salt (I-06). Time, platform and git state go only to ``manifest.json``.
Sanitised (GPL-derived) sources are kept in ``<data_dir>/cache``, not in the results
directory (I-16), and ``publishable.json`` says which result files may be shared.
"""

from __future__ import annotations

import re
import shutil
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import __version__
from .cwe import CategoryMap, CweGraph
from .datasets.fetch import dataset_root, load_spec, verify
from .export.public_profile import load_profile, residue, to_public
from .gold.benchmark import BenchCase, label_findings, read_expected_results
from .manifest import build_manifest, display_path
from .model import Finding, require_valid
from .normalize.sarif import normalize_file
from .report import render_markdown
from .sanitize.java import SanitizeSpec, load_or_create_salt, mask_ids, sanitize_cases
from .scoring import fp as fpm
from .scoring import stats
from .scoring.rank import level_score, rank_metrics
from .split.groups import GroupSpec, nn_label_transfer, shingles, split_cases, view_signature
from .triagers.rule import CodeView, Example, make
from .util import (
    read_json,
    read_yaml,
    sha256_file,
    sha256_text,
    stable_hash_int,
    write_json,
    write_jsonl,
)

CI_METRICS = ("FPRR", "TPLR", "J", "MCC", "precision_keep")
PHASES = ("dev", "test")
README_SCAN_HINT = ("appsec-triage-bench v0.1 does not build or scan; create the SARIF with "
                    "the analysis tool yourself (README, section '실제 데이터로 돌리기')")

PUBLISHABLE = {
    "results.json": "aggregate metrics, no code",
    "report.md": "aggregate metrics, no code",
    "manifest.json": "hashes and versions; no host name, user name or absolute path",
    "views.sample.json": "static signatures of a few findings, no code",
}
LOCAL_ONLY = {
    "findings.jsonl": "tool messages may quote source code",
    "gold.jsonl": "derived from the dataset's answer file (DESIGN §4.5: local by default)",
    "split.json": "per-case split; publication decided with the gold policy (v0.2)",
}


class PhaseError(PermissionError):
    pass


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
        raise FileNotFoundError(f"dataset {spec['name']} not found; run `atb fetch {spec_path}`"
                                " first")
    verified = verify(spec, root)
    layout = spec["layout"]
    cases = read_expected_results(root / layout["expected_results"])
    pattern = re.compile(layout["test_name_pattern"])
    ext = layout.get("extension", ".java")
    case_files = {p.stem: p for p in sorted((root / layout["testcode_dir"]).glob(f"*{ext}"))
                  if pattern.fullmatch(p.stem)}
    missing = sorted(set(cases) - set(case_files))
    if missing:
        raise ValueError(f"{len(missing)} test cases have no source file, e.g. {missing[:3]}")
    return Dataset(spec, spec_path, root, cases, case_files, verified)


def load_sanitize_spec(path: str, ds: Dataset, salt: str) -> SanitizeSpec:
    layout = ds.spec["layout"]
    return SanitizeSpec.load(path, test_name_pattern=layout["test_name_pattern"],
                             test_name_prefix=layout["test_name_prefix"],
                             categories=sorted({c.category for c in ds.cases.values()}),
                             salt=salt)


def sanitize_into_cache(ds: Dataset, sanitize_spec_path: str, data_dir: str, salt: str):
    """Sanitise the dataset into ``<data_dir>/cache/sanitized/<dataset>/<key>/``.

    The key covers the spec, the salt (by hash) and the verified dataset, so ``atb scan``
    and ``atb run`` with the same data directory see the same opaque file names.
    Returns (spec, result, cache directory)."""
    san_spec = load_sanitize_spec(sanitize_spec_path, ds, salt)
    cache = (Path(data_dir) / "cache" / "sanitized" / ds.spec["name"] /
             sha256_text(san_spec.sha256 + sha256_text(salt) + repr(ds.verified))[:16])
    if cache.exists():
        shutil.rmtree(cache)
    san = sanitize_cases(ds.case_files, cache, san_spec)
    return san_spec, san, cache


def code_sha256() -> str:
    """Hash of this package's Python sources and bundled schemas (part of run_id)."""
    pkg = Path(__file__).resolve().parent
    files = sorted(p for p in pkg.rglob("*") if p.suffix in (".py", ".json") and p.is_file())
    return sha256_text("".join(f"{p.relative_to(pkg).as_posix()}\0{sha256_file(p)}\n"
                               for p in files))


def find_uv_lock() -> Path | None:
    for cand in (Path.cwd() / "uv.lock", Path(__file__).resolve().parents[2] / "uv.lock"):
        if cand.is_file():
            return cand
    return None


def _check_prereg(exp: dict[str, Any], phase: str) -> dict[str, Any] | None:
    if phase not in PHASES:
        raise ValueError(f"phase must be one of {PHASES}")
    pre = exp.get("prereg")
    if phase == "dev":
        return None
    if not pre or not pre.get("path") or not pre.get("sha256"):
        raise PhaseError("test phase refused: the experiment has no `prereg: {path, sha256}`. "
                         "Preregister the hypotheses first (DESIGN §2.1), then pin the file.")
    p = Path(pre["path"])
    if not p.is_file():
        raise PhaseError(f"test phase refused: prereg file {display_path(p)} not found")
    actual = sha256_file(p)
    if actual != pre["sha256"]:
        raise PhaseError(f"test phase refused: prereg sha256 mismatch for {display_path(p)} "
                         f"(file {actual[:12]}…, experiment {str(pre['sha256'])[:12]}…)")
    return {"path": display_path(p), "sha256": actual}


def null_tool(f: Finding) -> Finding:
    """The finding as an information-free tool would report it (I-01 control)."""
    cwe = min(f.cwe) if f.cwe else 0
    return replace(f, rule_id=f"null-cwe-{cwe}", rule_name=None, level="warning",
                   level_source="result", rank=-1.0, flow_length=0, message=None,
                   fingerprints={}, partial_fingerprints={}, snippet_sha256=None)


def dev_folds(case_group: dict[str, str], case_category: dict[str, str], dev_cases: list[str],
              k: int, seed: int) -> dict[str, int]:
    """Group-level k-fold assignment inside dev, balanced per category. Returns case → fold."""
    groups: dict[str, list[str]] = defaultdict(list)
    for c in dev_cases:
        groups[case_group[c]].append(c)
    by_cat: dict[str, list[str]] = defaultdict(list)
    for g, members in groups.items():
        top = Counter(case_category[m] for m in members).most_common(1)[0][0]
        by_cat[top].append(g)
    fold_of_group: dict[str, int] = {}
    for cat in sorted(by_cat):
        sizes = [0] * k
        for g in sorted(by_cat[cat], key=lambda g: (-len(groups[g]),
                                                     stable_hash_int(seed, "fold", g), g)):
            f = min(range(k), key=lambda i: (sizes[i], i))
            fold_of_group[g] = f
            sizes[f] += len(groups[g])
    return {c: fold_of_group[case_group[c]] for c in dev_cases}


def _evaluate(m_cfg: dict[str, Any], plan: list[tuple[list[Example], list[Example]]],
              cluster_of: dict[str, str], taus: list[float], min_cat: int, b_iter: int,
              seed: int, category_of: dict[str, str]) -> tuple[dict[str, Any], list[dict], dict]:
    """Fit/score one method over (train, eval) pairs. Returns (entry, eval decisions, clusters)."""
    decisions: list[dict[str, Any]] = []
    fold_rows: list[tuple[list[tuple[float, int]], list[tuple[float, int]]]] = []
    fold_j: list[float | None] = []
    method = None
    for train, evaluate in plan:
        method = make(m_cfg["id"], m_cfg.get("params"))
        method.fit(train)
        dec = [method.decide(e) for e in evaluate]
        for d in dec:
            require_valid(d, "decision.schema.json")
        decisions += dec
        lab = [(("TP" if e.y else "FP"), d["decision"]) for e, d in zip(evaluate, dec, strict=True)]
        fold_j.append(fpm.metrics(fpm.counts(lab))["J"])
        if method.outputs_probability:
            # Findings without p_tp (e.g. an unparseable LLM answer) are left out (§6.1).
            train_rows = [(p, e.y) for e in train if (p := method.p_tp(e)) is not None]
            held_rows = [(d["p_tp"], e.y) for e, d in zip(evaluate, dec, strict=True)
                         if d["p_tp"] is not None]
            fold_rows.append((train_rows, held_rows))
    examples = [e for _, ev in plan for e in ev]
    y_of = {e.finding.finding_id: e.y for e in examples}
    pairs = [("TP" if y_of[d["finding_id"]] else "FP", d["decision"]) for d in decisions]
    clusters = sorted({cluster_of[d["finding_id"]] for d in decisions})
    cc = {c: dict.fromkeys(fpm.COUNT_KEYS, 0) for c in clusters}
    for d, pr in zip(decisions, pairs, strict=True):
        cid = cluster_of[d["finding_id"]]
        cc[cid] = fpm.add_counts(cc[cid], fpm.counts([pr]))
    per_cluster = [cc[c] for c in clusters]
    by_cat: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for d, pr in zip(decisions, pairs, strict=True):
        by_cat[category_of[d["finding_id"]]].append(pr)
    per_cat = {c: fpm.metrics(fpm.counts(v)) for c, v in sorted(by_cat.items())}
    included = [c for c, m in per_cat.items() if m["n_tp"] >= min_cat and m["n_fp"] >= min_cat]
    macro = {k: (sum(per_cat[c][k] for c in included) / len(included) if included else None)
             for k in ("FPRR", "TPLR", "J")}
    entry: dict[str, Any] = {
        "params": method.params() if method else {},
        "outputs_probability": bool(method and method.outputs_probability),
        "metrics": fpm.metrics(fpm.counts(pairs)),
        "ci95": {name: stats.bootstrap_ci(per_cluster, stats.metric_fn(name),
                                          iterations=b_iter, seed=seed) for name in CI_METRICS},
        "macro": {**macro, "categories_included": included,
                  "categories_insufficient": sorted(set(per_cat) - set(included)),
                  "min_tp_and_fp_per_category": min_cat},
        "per_category": per_cat,
        "fold_J": fold_j if len(plan) > 1 else None,
    }
    if entry["outputs_probability"]:
        rows = [(d["p_tp"], y_of[d["finding_id"]]) for d in decisions if d["p_tp"] is not None]
        entry["p_tp_missing"] = sum(1 for d in decisions if d["p_tp"] is None)
        entry["brier"] = fpm.brier(rows)
        entry["ece"] = fpm.ece(rows)
        entry["constrained_fprr"] = [fpm.constrained_fprr_folds(fold_rows, t) for t in taus]
    else:
        entry["brier"] = entry["ece"] = None
        entry["constrained_fprr"] = None
    return entry, decisions, {"clusters": clusters, "per_cluster": per_cluster}


def run(experiment_path: str, results_dir: str = "results", *, phase: str = "dev",
        data_dir: str | None = None, argv: list[str] | None = None) -> dict[str, Any]:
    exp = read_yaml(experiment_path)
    prereg = _check_prereg(exp, phase)
    data_dir = data_dir or exp.get("data_dir", "data")
    ds = load_dataset(exp["dataset"], data_dir)
    for s in exp["sarif"]:
        if not Path(s["path"]).is_file():
            raise FileNotFoundError(f"SARIF input '{display_path(s['path'])}' not found. "
                                    + README_SCAN_HINT)
    salt, salt_source = load_or_create_salt(data_dir)

    # Content hashes of every input, keyed by role → run_id (independent of path spelling).
    roles: dict[str, str] = {
        "experiment": experiment_path, "dataset_spec": exp["dataset"],
        "sanitize_spec": exp["sanitize"], "groups_spec": exp["groups"],
        "cwe_map": exp["cwe_map"],
        "public_profile": exp.get("public_profile", "specs/sarif/public-profile.yaml"),
    }
    for i, s in enumerate(exp["sarif"]):
        roles[f"sarif[{i}]"] = s["path"]
    if exp.get("sarif_schema") and Path(exp["sarif_schema"]).exists():
        roles["sarif_schema"] = exp["sarif_schema"]
    if exp.get("cwe_xml"):
        roles["cwe_xml"] = exp["cwe_xml"]
    if prereg:
        roles["prereg"] = exp["prereg"]["path"]
    uv_lock = find_uv_lock()
    if uv_lock:
        roles["uv_lock"] = str(uv_lock)
    role_hash = {r: sha256_file(p) for r, p in roles.items()}
    code_hash = code_sha256()
    layout = ds.spec["layout"]

    # 1. normalise
    findings: list[Finding] = []
    norm_stats = {}
    for s in exp["sarif"]:
        fs, st = normalize_file(s["path"], tier=s.get("tier", "public"),
                                start_index=len(findings), schema_path=exp.get("sarif_schema"))
        findings += fs
        norm_stats[display_path(s["path"])] = st
    for f in findings:
        require_valid(f.to_dict(), "finding.schema.json")

    # 2. sanitise into the local cache (never into results/), mask IDs for everything downstream
    san_spec, san, cache = sanitize_into_cache(ds, exp["sanitize"], data_dir, salt)
    masked_src = {n: mask_ids((cache / rel).read_text(encoding="utf-8"), san_spec)
                  for n, rel in san.files.items()}

    # 3. gold (scorer side: the only place that holds the alias)
    cwe_map = CategoryMap.load(exp["cwe_map"])
    # A tool may name a weakness with another CWE than the dataset's category (Bandit:
    # eval → CWE-78). The map's explicit per-rule table fixes that before anything reads
    # the CWE (gold and method features alike).
    for f in findings:
        f.cwe = cwe_map.remap(f.tool, f.rule_id, f.cwe)
    graph = CweGraph.from_xml(exp["cwe_xml"]) if exp.get("cwe_xml") else None
    gold = label_findings(findings, ds.cases, layout["test_name_pattern"], cwe_map, graph,
                          alias=san.alias)
    for g in gold:
        require_valid(g, "gold.schema.json")

    # 3b. refuse silent garbage (V-01): SARIF scanned on another sanitised tree, or most
    # findings not mapping to any test case, must fail instead of yielding all-N/A results.
    check_scan_provenance(exp["sarif"], san_spec, salt)
    unmapped = sum(1 for g in gold if g["reason"] in ("not-a-test-case", "unknown-test-case"))
    min_mapped = float(exp.get("min_mapped_fraction", 0.5))
    if findings and (len(findings) - unmapped) / len(findings) < min_mapped:
        raise ValueError(
            f"only {100 * (len(findings) - unmapped) / len(findings):.1f}% of findings map to "
            f"a test case (minimum {100 * min_mapped:.0f}%). Was the SARIF scanned on a tree "
            "sanitised with another salt or data directory? Re-run `atb scan` with this "
            "--data-dir.")
    mapping_hash = sha256_text(repr(sorted((g["finding_id"], g["test_case"], g["label"])
                                           for g in gold)))
    run_tier = run_tier_of(exp["sarif"])
    run_id = (f"{exp['id']}-{phase}-" + sha256_text(chr(31).join(
        [__version__, code_hash, phase, mapping_hash,
         *(f"{r}={h}" for r, h in sorted(role_hash.items())),
         repr(sorted(ds.verified["files"].items())),
         repr(sorted((k, v["sha256"]) for k, v in ds.verified["trees"].items()))]))[:12])
    out = Path(results_dir) / run_id
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    write_jsonl(out / "findings.jsonl", (f.to_dict() for f in findings))
    write_jsonl(out / "gold.jsonl", gold)

    # 4. split (stratified by the dataset truth; methods never see it)
    group_spec = GroupSpec.from_dict(read_yaml(exp["groups"]))
    sp = exp.get("split", {})
    case_category = {n: c.category for n, c in ds.cases.items()}
    case_label = {n: c.real for n, c in ds.cases.items()}
    split = split_cases(masked_src, case_category, group_spec, seed=int(sp.get("seed", 0)),
                        dev_fraction=float(sp.get("dev_fraction", 0.5)),
                        near_dup_threshold=float(sp.get("near_dup_threshold", 0.9)),
                        labels=case_label if sp.get("stratify_by_label", True) else None,
                        nn_dev_to_test=(phase == "test"))
    write_json(out / "split.json", split)
    side_of = {n: c["split"] for n, c in split["cases"].items()}
    group_of = {n: c["group"] for n, c in split["cases"].items()}

    # 5. examples (views carry no dataset category: I-19)
    cwe_to_cat: dict[int, list[str]] = defaultdict(list)
    for cat in cwe_map.categories.values():
        for cw in cat.accept:
            cwe_to_cat[cw].append(cat.name)
    label_of = {g["finding_id"]: g for g in gold}
    dev: list[Example] = []
    test: list[Example] = []
    case_of: dict[str, str] = {}
    label_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for f in findings:
        g = label_of[f.finding_id]
        name = g["test_case"]
        side = side_of.get(name, "none")
        label_counts[side][g["label"]] += 1
        if g["label"] not in ("TP", "FP"):
            continue
        view = CodeView(masked_src[name], view_signature(masked_src[name], f.cwe, group_spec,
                                                         cwe_to_cat))
        ex = Example(f, view, 1 if g["label"] == "TP" else 0)
        case_of[f.finding_id] = name
        if side == "dev":
            dev.append(ex)
        elif side == "test":
            test.append(ex)
        else:
            raise ValueError(f"scored finding {f.finding_id} has no split side")
    write_json(out / "views.sample.json",
               {e.finding.finding_id: e.view.signature for e in dev[:5]})
    category_of = {fid: case_category[c] for fid, c in case_of.items()}
    cluster_of = {fid: group_of[c] for fid, c in case_of.items()}

    # 6. evaluation plan
    st_cfg = exp.get("statistics", {})
    b_iter = int(st_cfg.get("bootstrap_iterations", 10000))
    p_iter = int(st_cfg.get("permutation_iterations", 10000))
    seed = int(st_cfg.get("seed", 0))
    taus = [float(t) for t in exp.get("constrained_tau", [0.01, 0.05])]
    min_cat = int(exp.get("min_per_category", 20))
    k = int((exp.get("dev_cv") or {}).get("folds", 5))
    dev_cases = sorted(n for n, s in side_of.items() if s == "dev")
    fold_of = dev_folds(group_of, case_category, dev_cases, k, seed)

    def make_plan(xs_dev: list[Example], xs_test: list[Example]):
        if phase == "test":
            return [(xs_dev, xs_test)]
        return [([e for e in xs_dev if fold_of[case_of[e.finding.finding_id]] != i],
                 [e for e in xs_dev if fold_of[case_of[e.finding.finding_id]] == i])
                for i in range(k)]

    plan = make_plan(dev, test)
    null_dev = [replace(e, finding=null_tool(e.finding)) for e in dev]
    null_test = [replace(e, finding=null_tool(e.finding)) for e in test]
    null_plan = make_plan(null_dev, null_test)

    results_methods: dict[str, Any] = {}
    per_cluster: dict[str, list[dict[str, int]]] = {}
    leak_null: dict[str, Any] = {}
    (out / "decisions").mkdir()
    suffix = "test" if phase == "test" else "dev-cv"
    clusters: list[str] = []
    eval_examples = [e for _, ev in plan for e in ev]
    rels = [e.y for e in eval_examples]
    rank_seed = seed
    ranking: dict[str, Any] = {
        "relevance": "TP = 1, FP = 0 (T3 gold)",
        "rk-random": rank_metrics([0.0] * len(rels), rels, seed=rank_seed),
        "rk-level": rank_metrics([level_score(e.finding.level, e.finding.rank)
                                  for e in eval_examples], rels, seed=rank_seed),
    }
    llm_sessions = {}
    for m_cfg in exp["methods"]:
        if m_cfg["id"] == "fp-llm-0shot":
            # One session (provider, budget, usage) for every fold of this method (V-03);
            # the budget ledger in the data directory makes the caps cumulative.
            from .triagers.llm import LLMSession

            p = dict(m_cfg.get("params", {}))
            llm_dir = Path(data_dir) / "cache" / "llm"
            session = LLMSession(p.get("provider", "mock"), p.get("fixture"),
                                 p.get("record_fixture", False), p.get("model"),
                                 p.get("prices"), str(llm_dir / "ledger.jsonl"))
            llm_sessions[m_cfg["id"]] = session
            if session.provider.name != "mock":
                p["cache_dir"] = str(llm_dir / "responses")
            m_cfg = {**m_cfg, "params": {**p, "_session": session}}
        entry, decisions, cl = _evaluate(m_cfg, plan, cluster_of, taus, min_cat, b_iter, seed,
                                         category_of)
        if entry["outputs_probability"]:
            ranking[f"rk-fp-score[{m_cfg['id']}]"] = rank_metrics(
                [d["p_tp"] if d["p_tp"] is not None else -1.0 for d in decisions], rels,
                seed=rank_seed)
        entry["eval"] = "test" if phase == "test" else "dev-cv"
        if phase == "dev" and m_cfg["id"] not in llm_sessions:
            full = make(m_cfg["id"], m_cfg.get("params"))
            full.fit(dev)
            entry["params"] = full.params()
        results_methods[m_cfg["id"]] = entry
        per_cluster[m_cfg["id"]] = cl["per_cluster"]
        clusters = cl["clusters"]
        write_jsonl(out / "decisions" / f"{m_cfg['id']}.{suffix}.jsonl", decisions)
        if m_cfg["id"] == "fp-llm-0shot":
            # The null-tool view changes the prompt, which would need new model calls.
            leak_null[m_cfg["id"]] = {"J": None, "FPRR": None, "TPLR": None,
                                      "note": "not run: would need new model calls"}
        else:
            n_entry, _, _ = _evaluate(m_cfg, null_plan, cluster_of, [], min_cat, 0, seed,
                                      category_of)
            leak_null[m_cfg["id"]] = {k2: n_entry["metrics"][k2]
                                      for k2 in ("J", "FPRR", "TPLR")}

    sh = {n: shingles(src) for n, src in masked_src.items()}
    if phase == "test":
        nn_folds = [(dev_cases, sorted(n for n, s in side_of.items() if s == "test"))]
    else:
        nn_folds = [([c for c in dev_cases if fold_of[c] != i],
                     [c for c in dev_cases if fold_of[c] == i]) for i in range(k)]
    leakage = {
        "null_tool": leak_null,
        "nn_label_transfer": {**nn_label_transfer(sh, case_category, case_label, nn_folds),
                              "unit": "test case", "eval": suffix},
        "note": "J obtainable without tool signal; read every method's J against it",
    }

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

    # 7. public profile export + residue check against every source file of the dataset
    public: dict[str, Any] = {}
    if exp.get("export_public", False):
        profile = load_profile(exp.get("public_profile"))
        ext = ds.spec["layout"].get("extension", ".java")
        originals = [p.read_text(encoding="utf-8") for p in sorted(ds.root.rglob(f"*{ext}"))]
        for s in exp["sarif"]:
            if s.get("tier", "public") == "local":
                # Local-tier tool output (e.g. CodeQL) is never published (DESIGN §4.5-5).
                public[display_path(s["path"])] = {"skipped": "local tier: not published"}
                continue
            pub = to_public(read_json(s["path"]), profile)
            target = out / "public" / (Path(s["path"]).stem + ".public.sarif")
            write_json(target, pub)
            public[display_path(s["path"])] = {
                "file": target.relative_to(out).as_posix(),
                "residue": residue(pub, originals, int(profile["residue_ngram"]))}

    changed = san.changed_strings
    results = {
        "schema": "atb-results/0.2",
        "run_id": run_id,
        "phase": phase,
        "tier": run_tier,
        "prereg": prereg,
        "package_version": __version__,
        "code_sha256": code_hash,
        "experiment": {"id": exp["id"], "path": display_path(experiment_path)},
        "dataset": {"name": ds.spec["name"], "spec": display_path(ds.spec_path),
                    "cases": len(ds.cases), "verified": ds.verified},
        "normalize": norm_stats,
        "sanitize": {"spec": san_spec.id, "rule_hits": san.rule_hits, "clues": san.clues,
                     "changed_string_literals": {
                         "distinct": len(changed), "total": sum(changed.values()),
                         "top": dict(sorted(changed.items(), key=lambda kv: (-kv[1], kv[0]))[:50])},
                     "line_count_mismatches": san.line_mismatches,
                     "compile_check": "not performed in v0.1",
                     "before_after_scan_check": "not performed in v0.1"},
        "labels": {side: dict(sorted(c.items())) for side, c in sorted(label_counts.items())},
        "split": split["summary"],
        "scoring": {"eval": suffix, "dev_findings": len(dev),
                    "test_findings": len(test) if phase == "test" else None,
                    "dev_cv_folds": k if phase == "dev" else None,
                    "eval_clusters": len(clusters), "cluster_unit": "template group (merged)",
                    "bootstrap_iterations": b_iter, "permutation_iterations": p_iter,
                    "seed": seed},
        "methods": results_methods,
        "llm_usage": ({mid: s_.usage() for mid, s_ in llm_sessions.items()}
                      if len(llm_sessions) > 1 else
                      next(iter(llm_sessions.values())).usage() if llm_sessions else None),
        "leakage": leakage,
        "ranking": ranking,
        "comparisons": comparisons,
        "public_export": public,
    }
    write_json(out / "results.json", results)
    (out / "report.md").write_text(render_markdown(results), encoding="utf-8")
    inputs = {display_path(roles[r]) if r != "uv_lock" else "uv.lock": h
              for r, h in role_hash.items()}
    write_json(out / "manifest.json", build_manifest(
        run_id, exp, inputs, ds.verified, argv or [], phase=phase, prereg=prereg,
        salt={"sha256": sha256_text(salt), "source": salt_source},
        uv_lock_sha256=role_hash.get("uv_lock")))
    _write_publishable(out, run_tier)
    return results


def check_scan_provenance(sarifs: list[dict[str, Any]], san_spec: SanitizeSpec,
                          salt: str) -> None:
    """Compare each SARIF's ``.scan.json`` (if any) with the current sanitised tree."""
    for s in sarifs:
        rec_path = Path(s["path"]).with_suffix(".scan.json")
        if not rec_path.is_file():
            continue
        san = read_json(rec_path).get("sanitized")
        if not san:
            continue
        if san.get("salt_sha256") != sha256_text(salt):
            raise ValueError(f"SARIF '{display_path(s['path'])}' was scanned on a tree made "
                             "with a different sanitising salt (other data directory or "
                             "ATB_SANITIZE_SALT); its opaque file names cannot be mapped. "
                             "Re-run `atb scan` with this --data-dir.")
        if san.get("spec_sha256") != san_spec.sha256:
            raise ValueError(f"SARIF '{display_path(s['path'])}' was scanned on a tree made "
                             "with a different sanitize spec; re-run `atb scan`.")


def run_tier_of(sarifs: list[dict[str, Any]]) -> str:
    """'local' if any input is local tier, by the experiment or by its scan record (V-02)."""
    for s in sarifs:
        if s.get("tier", "public") == "local":
            return "local"
        rec_path = Path(s["path"]).with_suffix(".scan.json")
        if rec_path.is_file() and read_json(rec_path).get("tier") == "local":
            return "local"
    return "public"


LOCAL_TIER_REASON = "run uses local-tier tool output: results are not published (DESIGN §4.5-5)"


def _write_publishable(out: Path, tier: str = "public") -> None:
    files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    pub, local = {}, {}
    for f in files:
        if tier == "local" and f != "manifest.json":
            local[f] = LOCAL_TIER_REASON
        elif f in PUBLISHABLE:
            pub[f] = PUBLISHABLE[f]
        elif f.startswith("decisions/"):
            pub[f] = "finding IDs, decisions and scores; no code"
        elif f.startswith("public/"):
            pub[f] = "SARIF public profile, residue-checked"
        elif f in LOCAL_ONLY:
            local[f] = LOCAL_ONLY[f]
        else:
            local[f] = "not reviewed for publication"
    write_json(out / "publishable.json", {
        "tier": tier, "publishable": pub, "local_only": local,
        "note": "Share only files under 'publishable'. Sanitised sources live in the local "
                "data cache, never here."})
