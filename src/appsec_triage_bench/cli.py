"""Command line: ``atb <command>``.

Commands: triage (for your own SARIF results), and the benchmark commands fetch,
verify, normalize, sanitize, split, run, export-public, methods, tools, deps, scan, t1,
annotate. See README for which ones touch the network or need a
container engine.
"""

from __future__ import annotations

import argparse
import json
import os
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

    res = run(a.experiment, a.results_dir, phase=a.phase,
              data_dir=a.data_dir or os.environ.get("ATB_DATA_DIR"),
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


def _resource_root() -> Path:
    """The clone this runs from (specs/, rules/ next to src/), else the copies of
    specs/tools and rules packaged into the wheel (``uv tool install``)."""
    here = Path(__file__).resolve()
    repo = here.parents[2]
    return repo if (repo / "specs" / "tools").is_dir() else here.parent / "_data"


REPO_ROOT = _resource_root()
# Tool installs, downloads and caches. A clone uses ./data; an installed CLI can point
# this anywhere with ATB_DATA_DIR (e.g. ~/.cache/atb) to keep it out of your project.
DATA_DIR = os.environ.get("ATB_DATA_DIR", "data")


TOOL_SPECS = {"maven": "specs/tools/maven-deps-benchmark-java.yaml",
              "semgrep": "specs/tools/semgrep-ce.yaml", "codeql": "specs/tools/codeql-cli.yaml",
              "bandit": "specs/tools/bandit.yaml", "trivy": "specs/tools/trivy.yaml",
              "gosec": "specs/tools/gosec.yaml", "spotbugs": "specs/tools/spotbugs.yaml"}


def _spec(tool: str, given: str | None) -> str:
    """Tool spec path: as given, else the default relative to the working directory, else
    the copy inside the clone this package was installed from."""
    if given:
        return given
    rel = TOOL_SPECS[tool]
    return rel if Path(rel).is_file() else str(REPO_ROOT / rel)


def _cmd_tools_fetch(a: argparse.Namespace) -> int:
    from .scan import adapters
    from .scan.tools import fetch_codeql

    spec = _spec(a.tool, a.spec)
    if a.tool == "codeql":
        rep = {"codeql": str(fetch_codeql(spec, a.data_dir))}
    elif a.tool == "bandit":
        rep = adapters.fetch_bandit(spec, a.data_dir, REPO_ROOT)
    elif a.tool == "trivy":
        rep = adapters.fetch_trivy_db(spec, a.data_dir)
    elif a.tool == "gosec":
        rep = adapters.fetch_gosec(spec, a.data_dir)
    else:
        rep = adapters.fetch_spotbugs(spec, a.data_dir, REPO_ROOT)
    print(json.dumps(rep, indent=2, sort_keys=True))
    return 0


def _cmd_deps(a: argparse.Namespace) -> int:
    from .pipeline import load_dataset
    from .scan.adapters import resolve_go_modules
    from .scan.tools import resolve_deps

    if sum(bool(x) for x in (a.dataset, a.go, a.maven_build)) != 1:
        raise ValueError("give exactly one of --dataset (Maven, for CodeQL/SpotBugs), "
                         "--go DIR (Go modules, for gosec) or --maven-build DIR (compile a "
                         "Maven project for SpotBugs)")
    if a.maven_build:
        from .scan.adapters import build_maven

        rep = build_maven(Path(a.maven_build), a.data_dir, _spec("maven", a.spec))
    elif a.go:
        rep = resolve_go_modules(Path(a.go), _spec("gosec", None), a.data_dir)
    else:
        ds = load_dataset(a.dataset, a.data_dir)
        rep = resolve_deps(ds, _spec("maven", a.spec), a.data_dir, write_lock=a.write_lock)
    print(json.dumps(rep, indent=2))
    return 0


def _cmd_scan(a: argparse.Namespace) -> int:
    from .pipeline import load_dataset, sanitize_into_cache
    from .sanitize.java import load_or_create_salt
    from .scan import adapters
    from .scan.tools import build_scan_tree, scan_codeql, scan_semgrep
    from .util import sha256_text, tree_sha256

    if not a.dataset and not a.tree:
        raise ValueError("give --tree DIR (your source tree) or --dataset SPEC")
    if a.tool == "codeql" and not a.dataset:
        raise ValueError("--tool codeql is wired for the benchmark datasets only "
                         "(--dataset); for your own code run the CodeQL CLI and pass its "
                         "SARIF to `atb triage`")
    ds = load_dataset(a.dataset, a.data_dir) if a.dataset else None
    if a.tree:
        tree = Path(a.tree)
        if not tree.is_dir():
            raise ValueError(f"--tree {a.tree}: not a directory")
        provenance = {"tree": {"kind": "given", "tree_sha256": tree_sha256(tree)[0]}}
    else:
        salt, _ = load_or_create_salt(a.data_dir)
        spec, san, cache = sanitize_into_cache(ds, a.sanitize or ds.spec.get(
            "default_sanitize", "specs/sanitize/benchmark-java.yaml"), a.data_dir, salt)
        tree = build_scan_tree(ds, san, cache, a.data_dir)
        # Which sanitised tree was scanned (V-01): `atb run` refuses a SARIF whose opaque
        # names come from another salt or sanitising spec.
        provenance = {"sanitized": {"salt_sha256": sha256_text(salt),
                                    "spec_sha256": spec.sha256, "cache_key": cache.name,
                                    "tree_sha256": tree_sha256(tree)[0]}}
    out = Path(a.out)
    spec = _spec(a.tool, a.spec)
    if a.tool == "semgrep":
        from .scan.tools import OWN_SEMGREP_RULES

        # Your own tree without --config: every own rule set (Java, Python, Go), so a
        # Python or Go repository is not scanned with Java-only rules (m-10). A dataset
        # keeps the spec's rules (the benchmark's pinned setup).
        config = a.config or (None if ds else sorted(OWN_SEMGREP_RULES))
        rec = scan_semgrep(tree, out, spec, REPO_ROOT, provenance, config=config)
    elif a.tool == "codeql":
        rec = scan_codeql(tree, out, spec, a.data_dir, ds, REPO_ROOT, provenance)
    elif a.tool == "bandit":
        rec = adapters.scan_bandit(tree, out, spec, a.data_dir, provenance)
    elif a.tool == "trivy":
        rec = adapters.scan_trivy(tree, out, spec, a.data_dir, provenance)
    elif a.tool == "gosec":
        rec = adapters.scan_gosec(tree, out, spec, a.data_dir, provenance)
    else:
        java = (ds.spec.get("scan_tree") or {}).get("java_sources") if ds and not a.tree \
            else None
        m2 = Path(a.data_dir) / "tools" / "m2" / ds.spec["name"] if ds else None
        if java and (m2 is None or not m2.is_dir()):
            raise ValueError("SpotBugs on a dataset compiles it against its Maven "
                             "dependencies: run `atb deps resolve --dataset ...` first")
        rec = adapters.scan_spotbugs(
            tree, out, spec, a.data_dir, REPO_ROOT, classes=a.classes,
            aux_jars=Path(a.aux_jars) if a.aux_jars else (m2 if java else None),
            compile_sources=java,
            support_sources=[ds.root / d for d in (ds.spec.get("scan_tree") or {}).get(
                "java_support_sources", [])] if java else None,
            provenance=provenance)
    print(json.dumps(rec, indent=2, sort_keys=True))
    for w in rec.get("warnings", []):
        print(f"atb: warning: {w}", file=sys.stderr)
    return 0


def _cmd_t1_prepare(a: argparse.Namespace) -> int:
    from .dedup.run import prepare
    from .pipeline import load_dataset

    ds = load_dataset(a.dataset, a.data_dir)
    print(json.dumps(prepare(ds, a.out_dir, a.data_dir, a.seed), indent=2))
    return 0


def _cmd_t1_run(a: argparse.Namespace) -> int:
    from .dedup.run import run

    res = run(a.experiment, a.results_dir,
              data_dir=a.data_dir or os.environ.get("ATB_DATA_DIR"))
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


def _cmd_triage(a: argparse.Namespace) -> int:
    from .triage.run import Options, triage

    formats = tuple(f.strip() for f in a.format.split(",") if f.strip())
    opt = Options(sarif=a.sarif, out_dir=a.out_dir, repo=a.repo, baseline=a.baseline,
                  decisions=a.decisions, kev=a.kev, fail_on=a.fail_on,
                  fail_scope=a.fail_scope, window=a.window, top=a.top, formats=formats,
                  strip_prefix=a.strip_prefix or [], category=a.category,
                  sarif_schema=a.sarif_schema)
    doc, code, timings = triage(opt)
    s = doc["summary"]
    b = s["baseline"]
    lines = [f"{s['results']} results -> {s['issues']} issues "
             f"({s['merged_results']} merged, {s['multi_tool_issues']} multi-tool)",
             "by priority: " + ", ".join(f"{k} {v}" for k, v in s["by_bucket"].items())]
    if b:
        lines.append(f"baseline: new {b['new']}, unchanged {b['unchanged']}, "
                     f"updated {b['updated']}, absent {b['absent']}")
    g = doc["gate"]
    if g["fail_on"] != "never":
        lines.append(f"gate --fail-on {g['fail_on']} ({g['scope']}): "
                     f"{len(g['breaching'])} breaching -> exit {code}")
    for w in doc["warnings"]:
        lines.append(f"warning: {w}")
    lines.append(f"wrote {', '.join(opt.formats)} to {a.out_dir}/")
    if not a.quiet:
        print("\n".join(lines))
    print(f"atb triage: {s['results']} results in {timings['total_s']:.2f}s",
          file=sys.stderr)
    return code


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="atb", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=f"atb {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("fetch", help="download a pinned dataset/standard and verify sha256")
    f.add_argument("spec")
    f.add_argument("--data-dir", default=DATA_DIR)
    f.add_argument("--allow-archive-drift", action="store_true",
                   help="accept a re-compressed archive if all file/tree hashes still match")
    f.add_argument("--force", action="store_true")
    f.set_defaults(func=_cmd_fetch)

    v = sub.add_parser("verify", help="re-check sha256 of an already fetched dataset")
    v.add_argument("spec")
    v.add_argument("--data-dir", default=DATA_DIR)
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
    s.add_argument("--data-dir", default=DATA_DIR)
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
    sp.add_argument("--data-dir", default=DATA_DIR)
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
                   help="fetched data, salt and sanitised cache (default: $ATB_DATA_DIR, "
                        "else the experiment's data_dir, else ./data)")
    r.set_defaults(func=_cmd_run)

    m = sub.add_parser("methods", help="list triage methods")
    m.set_defaults(func=_cmd_methods)

    t = sub.add_parser("tools", help="analysis tool binaries")
    tsub = t.add_subparsers(dest="tools_cmd", required=True)
    tf = tsub.add_parser("fetch", help="download/install a pinned analysis tool (network)")
    tf.add_argument("--tool", choices=sorted(TOOL_SPECS.keys() - {"semgrep", "maven"}),
                    default="codeql",
                    help="codeql: CLI bundle; bandit: pip --require-hashes; trivy: "
                         "vulnerability DB; gosec: go install; spotbugs: SpotBugs + FSB")
    tf.add_argument("--spec", help="tool spec (default: specs/tools/<tool>.yaml)")
    tf.add_argument("--data-dir", default=DATA_DIR)
    tf.set_defaults(func=_cmd_tools_fetch)

    d = sub.add_parser("deps", help="dataset build dependencies (for CodeQL types)")
    dsub = d.add_subparsers(dest="deps_cmd", required=True)
    dr = dsub.add_parser("resolve", help="resolve Maven deps of a dataset (checked against "
                                         "the committed lock) or Go modules of a tree "
                                         "(network, in a container)")
    dr.add_argument("--dataset")
    dr.add_argument("--go", metavar="DIR", help="Go module tree to download modules for "
                                                "(gosec)")
    dr.add_argument("--maven-build", metavar="DIR",
                    help="copy a Maven project, compile it and collect its jars (SpotBugs "
                         "input); prints the tree, classes and jar paths to scan")
    dr.add_argument("--spec", help="Maven spec (default: "
                                    "specs/tools/maven-deps-benchmark-java.yaml)")
    dr.add_argument("--write-lock", action="store_true")
    dr.add_argument("--data-dir", default=DATA_DIR)
    dr.set_defaults(func=_cmd_deps)

    sc = sub.add_parser("scan", help="run a pinned analysis tool in a local container "
                                     "(--network none) and write SARIF")
    sc.add_argument("--tool", choices=sorted(TOOL_SPECS.keys() - {"maven"}), required=True)
    sc.add_argument("--dataset", help="benchmark dataset spec: scan its sanitised tree")
    sc.add_argument("--sanitize", help="sanitising spec (default: the dataset's)")
    sc.add_argument("--tree", help="scan this directory (your code, or a T1 tree)")
    sc.add_argument("--config", action="append",
                    help="semgrep only: a local rules file, or java|python|go for this "
                         "project's own rules (repeatable). Default with --tree: all own "
                         "rules; with --dataset: the spec's rules")
    sc.add_argument("--classes", help="spotbugs only: directory of .class files, relative "
                                      "to --tree")
    sc.add_argument("--aux-jars", help="spotbugs only: directory of dependency jars")
    sc.add_argument("--spec", help="tool spec (default: specs/tools/<tool>.yaml)")
    sc.add_argument("--out", required=True, help="SARIF file to write (+ .scan.json)")
    sc.add_argument("--data-dir", default=DATA_DIR)
    sc.set_defaults(func=_cmd_scan)

    t1 = sub.add_parser("t1", help="T1 de-duplication on constructed ground truth")
    t1sub = t1.add_subparsers(dest="t1_cmd", required=True)
    tp = t1sub.add_parser("prepare", help="write base/revision/composite trees + records")
    tp.add_argument("--dataset", required=True)
    tp.add_argument("--out-dir", required=True)
    tp.add_argument("--seed", type=int, default=20261130)
    tp.add_argument("--data-dir", default=DATA_DIR)
    tp.set_defaults(func=_cmd_t1_prepare)
    tr = t1sub.add_parser("run", help="score dd-* methods on scanned T1 trees")
    tr.add_argument("experiment")
    tr.add_argument("--results-dir", default="results")
    tr.add_argument("--data-dir", default=None,
                    help="default: $ATB_DATA_DIR, else the experiment's data_dir, else ./data")
    tr.set_defaults(func=_cmd_t1_run)

    tg = sub.add_parser(
        "triage", help="de-duplicate, prioritise and track your SARIF results",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Read SARIF 2.1.0 files from any number of tools (Semgrep, CodeQL, "
                    "Bandit, SpotBugs, gosec, Trivy, ...), merge duplicates within and "
                    "across tools, compare with an earlier run, and score each issue's "
                    "priority and false-positive likelihood with the reasons. Offline; "
                    "nothing is uploaded.",
        epilog="outputs (in --out-dir): triage.json, report.md, report.html, triaged.sarif\n"
               "exit codes: 0 no issue at/above --fail-on in scope, 1 at least one,\n"
               "            2 bad input or usage (nothing written)\n"
               "example:\n"
               "  atb triage --sarif semgrep.sarif bandit.sarif --repo . \\\n"
               "      --baseline last/triage.json --fail-on high --out-dir atb-out")
    tg.add_argument("--sarif", nargs="+", action="extend", required=True, metavar="FILE",
                    help="SARIF 2.1.0 file(s); .gz accepted; repeat or list several")
    tg.add_argument("--repo", metavar="DIR",
                    help="source checkout the SARIF refers to: used to resolve paths, read "
                         "flagged lines for stable fingerprints and spot suppression "
                         "comments (strongly recommended)")
    tg.add_argument("--baseline", metavar="FILE",
                    help="triage.json (or its directory) of an earlier run: issues are "
                         "marked new/unchanged/updated, and missing ones reported absent")
    tg.add_argument("--decisions", metavar="FILE",
                    help="YAML/JSON list of {fingerprint, status: false-positive|"
                         "accepted-risk, reason, expires?}; matched issues skip the gate")
    tg.add_argument("--kev", metavar="FILE",
                    help="CISA KEV catalog JSON (downloaded by you); listed CVEs get "
                         "higher priority")
    tg.add_argument("--out-dir", default="atb-triage", metavar="DIR",
                    help="output directory (default: atb-triage)")
    tg.add_argument("--fail-on", default="never",
                    choices=["never", "critical", "high", "medium", "low", "info"],
                    help="exit 1 if an undecided issue in scope has this priority or "
                         "higher (default: never)")
    tg.add_argument("--fail-scope", choices=["new", "all"],
                    help="issues the gate looks at (default: new with --baseline, else all)")
    tg.add_argument("--window", type=int, default=3,
                    help="max line distance for merging results of different tools "
                         "(default 3)")
    tg.add_argument("--top", type=int, default=50,
                    help="issues listed in the reports (all are in JSON/SARIF; default 50)")
    tg.add_argument("--format", default="json,md,html,sarif",
                    help="comma-separated outputs: json,md,html,sarif (default: all)")
    tg.add_argument("--strip-prefix", action="append", metavar="PATH",
                    help="absolute path prefix to remove from SARIF URIs, e.g. the "
                         "container mount /src (repeatable)")
    tg.add_argument("--category", default="atb-triage",
                    help="SARIF automationDetails.id (GitHub code scanning category)")
    tg.add_argument("--sarif-schema", metavar="FILE",
                    help="OASIS SARIF 2.1.0 JSON schema; validate triaged.sarif against it")
    tg.add_argument("-q", "--quiet", action="store_true", help="no summary on stdout")
    tg.set_defaults(func=_cmd_triage)

    an = sub.add_parser("annotate", help="human annotation tooling (labels are not made here)")
    ansub = an.add_subparsers(dest="annotate_cmd", required=True)
    asmp = ansub.add_parser("sample", help="stratified annotation sheet from a run")
    asmp.add_argument("run_dir")
    asmp.add_argument("--out", required=True)
    asmp.add_argument("--n", type=int, default=100)
    asmp.add_argument("--seed", type=int, default=1)
    asmp.add_argument("--data-dir", default=DATA_DIR)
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
    except Exception as exc:  # noqa: BLE001 - a bug must not look like a gate result (1)
        import traceback

        traceback.print_exc(limit=3, file=sys.stderr)
        print(f"atb: internal error ({type(exc).__name__}: {exc}). This is a bug; please "
              "report it with the input that caused it (SECURITY.md for security bugs).",
              file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
