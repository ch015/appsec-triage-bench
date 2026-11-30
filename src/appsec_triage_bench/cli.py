"""Command line: ``atb <command>``.

Commands: fetch, verify, normalize, sanitize, split, run, export-public, methods,
tools, deps, scan, t1, annotate. See README for which ones touch the network or need a
container engine.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__


def _cmd_fetch(a: argparse.Namespace) -> int:
    from .datasets.fetch import fetch

    rep = fetch(a.spec, a.data_dir, allow_archive_drift=a.allow_archive_drift, force=a.force)
    print(json.dumps({"name": rep.name, "root": rep.root, "archive_sha256": rep.archive_sha256,
                      "archive_drift": rep.archive_drift, "verified": rep.verified},
                     indent=2, sort_keys=True))
    return 0


def _cmd_verify(a: argparse.Namespace) -> int:
    from .datasets.fetch import dataset_root, load_spec, verify

    spec = load_spec(a.spec)
    print(json.dumps(verify(spec, dataset_root(spec, a.data_dir)), indent=2, sort_keys=True))
    return 0


def _cmd_normalize(a: argparse.Namespace) -> int:
    from .normalize.sarif import normalize_file
    from .util import write_jsonl

    findings, report = [], {}
    for p in a.sarif:
        fs, st = normalize_file(p, tier=a.tier, start_index=len(findings), schema_path=a.schema)
        findings += fs
        report[p] = st
    write_jsonl(a.out, (f.to_dict() for f in findings))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def _cmd_sanitize(a: argparse.Namespace) -> int:
    from .pipeline import load_dataset, load_sanitize_spec
    from .sanitize.java import load_or_create_salt, sanitize_cases
    from .util import write_json

    ds = load_dataset(a.dataset, a.data_dir)
    salt, _ = load_or_create_salt(a.data_dir)
    spec = load_sanitize_spec(a.spec, ds, salt)
    out = Path(a.out)
    res = sanitize_cases(ds.case_files, out, spec)
    # The alias (opaque ID → test name) is scorer-side data: keep it next to, not inside,
    # the directory a method may be given.
    write_json(out.with_name(out.name + ".alias.json"), res.alias)
    summary = {"files": len(res.files), "rule_hits": res.rule_hits, "clues": res.clues,
               "changed_string_literals": res.changed_strings,
               "line_count_mismatches": res.line_mismatches}
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if res.clues["strict_total"] or res.line_mismatches else 0


def _cmd_split(a: argparse.Namespace) -> int:
    import tempfile

    from .pipeline import load_dataset, load_sanitize_spec
    from .sanitize.java import load_or_create_salt, mask_ids, sanitize_cases
    from .split.groups import GroupSpec, split_cases
    from .util import read_yaml, write_json

    ds = load_dataset(a.dataset, a.data_dir)
    salt, _ = load_or_create_salt(a.data_dir)
    spec = load_sanitize_spec(a.sanitize, ds, salt)
    with tempfile.TemporaryDirectory() as tmp:
        res = sanitize_cases(ds.case_files, Path(tmp), spec)
        sources = {n: mask_ids((Path(tmp) / rel).read_text(encoding="utf-8"), spec)
                   for n, rel in res.files.items()}
    group_spec = GroupSpec.from_dict(read_yaml(a.groups))
    if a.group_by:
        group_spec.group_by = a.group_by.split(",")
    split = split_cases(sources, {n: c.category for n, c in ds.cases.items()}, group_spec,
                        seed=a.seed, dev_fraction=a.dev_fraction,
                        near_dup_threshold=a.near_dup_threshold,
                        labels=None if a.no_stratify else {n: c.real for n, c in ds.cases.items()},
                        nn_dev_to_test=True)
    write_json(a.out, split)
    print(json.dumps(split["summary"], indent=2, sort_keys=True))
    return 0


def _cmd_export(a: argparse.Namespace) -> int:
    from .export.public_profile import load_profile, residue, to_public
    from .util import read_json, write_json

    profile = load_profile(a.profile)
    pub = to_public(read_json(a.sarif), profile)
    write_json(a.out, pub)
    rep = {"out": a.out}
    if a.sources_dir:
        srcs = [p.read_text(encoding="utf-8") for p in sorted(Path(a.sources_dir).rglob("*.java"))]
        rep["residue"] = residue(pub, srcs, int(profile["residue_ngram"]))
    print(json.dumps(rep, indent=2, sort_keys=True))
    return 1 if rep.get("residue", {}).get("hits") else 0


def _cmd_run(a: argparse.Namespace) -> int:
    from .pipeline import run

    res = run(a.experiment, a.results_dir, phase=a.phase, data_dir=a.data_dir,
              argv=["atb", *sys.argv[1:]])
    out = Path(a.results_dir) / res["run_id"]
    print((out / "report.md").read_text(encoding="utf-8"))
    print(f"wrote {out}/ (results.json, report.md, manifest.json, publishable.json, ...)")
    return 0


def _cmd_methods(_: argparse.Namespace) -> int:
    from .triagers.rule import registry

    for mid, cls in registry().items():
        print(f"{mid}\t{'p_tp' if cls.outputs_probability else 'decision only'}")
    return 0


REPO_ROOT = Path(__file__).resolve().parents[2]


def _cmd_tools_fetch(a: argparse.Namespace) -> int:
    from .scan.tools import fetch_codeql

    path = fetch_codeql(a.spec, a.data_dir)
    print(json.dumps({"codeql": str(path)}, indent=2))
    return 0


def _cmd_deps(a: argparse.Namespace) -> int:
    from .pipeline import load_dataset
    from .scan.tools import resolve_deps

    ds = load_dataset(a.dataset, a.data_dir)
    print(json.dumps(resolve_deps(ds, a.spec, a.data_dir, write_lock=a.write_lock), indent=2))
    return 0


def _cmd_scan(a: argparse.Namespace) -> int:
    from .pipeline import load_dataset, sanitize_into_cache
    from .sanitize.java import load_or_create_salt
    from .scan.tools import build_scan_tree, scan_codeql, scan_semgrep
    from .util import sha256_text, tree_sha256

    ds = load_dataset(a.dataset, a.data_dir)
    if a.tree:
        tree = Path(a.tree)
        provenance = {"tree": {"kind": "given", "tree_sha256": tree_sha256(tree)[0]}}
    else:
        salt, _ = load_or_create_salt(a.data_dir)
        spec, san, cache = sanitize_into_cache(ds, a.sanitize, a.data_dir, salt)
        tree = build_scan_tree(ds, san, cache, a.data_dir)
        # Which sanitised tree was scanned (V-01): `atb run` refuses a SARIF whose opaque
        # names come from another salt or sanitising spec.
        provenance = {"sanitized": {"salt_sha256": sha256_text(salt),
                                    "spec_sha256": spec.sha256, "cache_key": cache.name,
                                    "tree_sha256": tree_sha256(tree)[0]}}
    out = Path(a.out)
    if a.tool == "semgrep":
        rec = scan_semgrep(tree, out, a.spec or "specs/tools/semgrep-ce.yaml", REPO_ROOT,
                           provenance)
    else:
        rec = scan_codeql(tree, out, a.spec or "specs/tools/codeql-cli.yaml", a.data_dir, ds,
                          REPO_ROOT, provenance)
    print(json.dumps(rec, indent=2, sort_keys=True))
    return 0


def _cmd_t1_prepare(a: argparse.Namespace) -> int:
    from .dedup.run import prepare
    from .pipeline import load_dataset

    ds = load_dataset(a.dataset, a.data_dir)
    print(json.dumps(prepare(ds, a.out_dir, a.data_dir, a.seed), indent=2))
    return 0


def _cmd_t1_run(a: argparse.Namespace) -> int:
    from .dedup.run import run

    res = run(a.experiment, a.results_dir, data_dir=a.data_dir)
    out = Path(a.results_dir) / res["run_id"]
    print((out / "report.md").read_text(encoding="utf-8"))
    print(f"wrote {out}/")
    return 0


def _cmd_annotate_sample(a: argparse.Namespace) -> int:
    from .annotate import sample_items

    n = sample_items(a.run_dir, a.out, a.n, a.seed, a.data_dir)
    print(f"wrote {n} items to {a.out} (labels empty: to be filled by two people)")
    return 0


def _cmd_annotate_agreement(a: argparse.Namespace) -> int:
    from .annotate import agreement

    print(json.dumps(agreement(a.first, a.second), indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="atb", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=f"atb {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("fetch", help="download a pinned dataset/standard and verify sha256")
    f.add_argument("spec")
    f.add_argument("--data-dir", default="data")
    f.add_argument("--allow-archive-drift", action="store_true",
                   help="accept a re-compressed archive if all file/tree hashes still match")
    f.add_argument("--force", action="store_true")
    f.set_defaults(func=_cmd_fetch)

    v = sub.add_parser("verify", help="re-check sha256 of an already fetched dataset")
    v.add_argument("spec")
    v.add_argument("--data-dir", default="data")
    v.set_defaults(func=_cmd_verify)

    n = sub.add_parser("normalize", help="SARIF 2.1.0 → findings JSONL")
    n.add_argument("sarif", nargs="+")
    n.add_argument("--out", required=True)
    n.add_argument("--tier", choices=["public", "local"], default="public")
    n.add_argument("--schema", help="official SARIF JSON schema file (optional)")
    n.set_defaults(func=_cmd_normalize)

    s = sub.add_parser("sanitize", help="line-preserving clue removal + clue detection")
    s.add_argument("--dataset", required=True)
    s.add_argument("--spec", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--data-dir", default="data")
    s.set_defaults(func=_cmd_sanitize)

    sp = sub.add_parser("split", help="template-group split with near-duplicate check")
    sp.add_argument("--dataset", required=True)
    sp.add_argument("--sanitize", required=True)
    sp.add_argument("--groups", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--seed", type=int, default=20261129)
    sp.add_argument("--dev-fraction", type=float, default=0.5)
    sp.add_argument("--near-dup-threshold", type=float, default=0.9)
    sp.add_argument("--group-by", help="comma-separated signature fields, overrides the spec")
    sp.add_argument("--no-stratify", action="store_true",
                    help="do not stratify by label (the pre-review v0.1 rule)")
    sp.add_argument("--data-dir", default="data")
    sp.set_defaults(func=_cmd_split)

    e = sub.add_parser("export-public", help="SARIF → public profile + residue check")
    e.add_argument("sarif")
    e.add_argument("--out", required=True)
    e.add_argument("--profile", default="specs/sarif/public-profile.yaml")
    e.add_argument("--sources-dir")
    e.set_defaults(func=_cmd_export)

    r = sub.add_parser("run", help="run an experiment end to end (offline)")
    r.add_argument("experiment")
    r.add_argument("--results-dir", default="results")
    r.add_argument("--phase", choices=["dev", "test"], default="dev",
                   help="dev: group CV inside dev only (default). test: needs a matching "
                        "prereg sha256 in the experiment")
    r.add_argument("--data-dir", default=None,
                   help="fetched data, salt and sanitised cache (default: experiment's "
                        "data_dir or ./data)")
    r.set_defaults(func=_cmd_run)

    m = sub.add_parser("methods", help="list triage methods")
    m.set_defaults(func=_cmd_methods)

    t = sub.add_parser("tools", help="analysis tool binaries")
    tsub = t.add_subparsers(dest="tools_cmd", required=True)
    tf = tsub.add_parser("fetch", help="download and verify the CodeQL bundle (network)")
    tf.add_argument("--spec", default="specs/tools/codeql-cli.yaml")
    tf.add_argument("--data-dir", default="data")
    tf.set_defaults(func=_cmd_tools_fetch)

    d = sub.add_parser("deps", help="dataset build dependencies (for CodeQL types)")
    dsub = d.add_subparsers(dest="deps_cmd", required=True)
    dr = dsub.add_parser("resolve", help="resolve Maven deps in a container (network) "
                                         "and check them against the committed lock")
    dr.add_argument("--dataset", required=True)
    dr.add_argument("--spec", default="specs/tools/maven-deps-benchmark-java.yaml")
    dr.add_argument("--write-lock", action="store_true")
    dr.add_argument("--data-dir", default="data")
    dr.set_defaults(func=_cmd_deps)

    sc = sub.add_parser("scan", help="run Semgrep CE or CodeQL in a local container "
                                     "(--network none) and write SARIF")
    sc.add_argument("--tool", choices=["semgrep", "codeql"], required=True)
    sc.add_argument("--dataset", required=True)
    sc.add_argument("--sanitize", default="specs/sanitize/benchmark-java.yaml")
    sc.add_argument("--tree", help="scan this directory instead of the sanitised tree "
                                   "(used for T1 trees)")
    sc.add_argument("--spec", help="tool spec (default: specs/tools/<tool>...)")
    sc.add_argument("--out", required=True)
    sc.add_argument("--data-dir", default="data")
    sc.set_defaults(func=_cmd_scan)

    t1 = sub.add_parser("t1", help="T1 de-duplication on constructed ground truth")
    t1sub = t1.add_subparsers(dest="t1_cmd", required=True)
    tp = t1sub.add_parser("prepare", help="write base/revision/composite trees + records")
    tp.add_argument("--dataset", required=True)
    tp.add_argument("--out-dir", required=True)
    tp.add_argument("--seed", type=int, default=20261130)
    tp.add_argument("--data-dir", default="data")
    tp.set_defaults(func=_cmd_t1_prepare)
    tr = t1sub.add_parser("run", help="score dd-* methods on scanned T1 trees")
    tr.add_argument("experiment")
    tr.add_argument("--results-dir", default="results")
    tr.add_argument("--data-dir", default=None)
    tr.set_defaults(func=_cmd_t1_run)

    an = sub.add_parser("annotate", help="human annotation tooling (labels are not made here)")
    ansub = an.add_subparsers(dest="annotate_cmd", required=True)
    asmp = ansub.add_parser("sample", help="stratified annotation sheet from a run")
    asmp.add_argument("run_dir")
    asmp.add_argument("--out", required=True)
    asmp.add_argument("--n", type=int, default=100)
    asmp.add_argument("--seed", type=int, default=1)
    asmp.add_argument("--data-dir", default="data")
    asmp.set_defaults(func=_cmd_annotate_sample)
    aag = ansub.add_parser("agreement", help="Cohen's kappa between two filled sheets")
    aag.add_argument("first")
    aag.add_argument("second")
    aag.set_defaults(func=_cmd_annotate_agreement)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f"atb: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
