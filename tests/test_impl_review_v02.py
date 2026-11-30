"""Regression tests for the v0.2 implementation review (V-01 … V-03, m-01 … m-12).

Written before the fixes; each failed on commit 3217df9. See IMPL-REVIEW-v0.2-RESPONSE.md
(kept outside the repository).
"""

from __future__ import annotations

import csv
import json
import re
import stat
from pathlib import Path

import pytest
import yaml

from appsec_triage_bench.pipeline import run
from appsec_triage_bench.scoring.rank import rank_metrics

EXP = "experiments/sample-fp-rule.yaml"
LLM_EXP = "experiments/sample-llm-mock.yaml"
SAMPLE_SARIF = "examples/sample/scan/fixture-sast.sarif"


def write_exp(tmp_path: Path, src: str = EXP, name: str = "exp.yaml", **changes) -> str:
    exp = yaml.safe_load(Path(src).read_text())
    exp.update(changes)
    p = tmp_path / name
    p.write_text(yaml.safe_dump(exp))
    return str(p)


# ---------------------------------------------------------------- V-01 salt / mapping
def test_V01_unmapped_findings_fail_instead_of_empty_results(repo_root, tmp_path):
    doc = json.loads(Path(SAMPLE_SARIF).read_text())
    for res in doc["runs"][0]["results"]:
        for loc in res.get("locations", []):
            art = loc["physicalLocation"]["artifactLocation"]
            art["uri"] = re.sub(r"SampleCase\d{5}", "Case00000000000", art["uri"])
    bad = tmp_path / "unmapped.sarif"
    bad.write_text(json.dumps(doc))
    exp = write_exp(tmp_path, sarif=[{"path": str(bad), "tier": "public"}])
    with pytest.raises(ValueError, match="map to a test case"):
        run(exp, str(tmp_path / "r"), data_dir=str(tmp_path / "d"))


def test_V01_scan_record_from_other_salt_is_rejected(repo_root, tmp_path):
    sarif = tmp_path / "s.sarif"
    sarif.write_text(Path(SAMPLE_SARIF).read_text())
    sarif.with_suffix(".scan.json").write_text(json.dumps({
        "tool": "x", "tier": "public",
        "sanitized": {"salt_sha256": "0" * 64, "spec_sha256": "x", "cache_key": "y"}}))
    exp = write_exp(tmp_path, sarif=[{"path": str(sarif), "tier": "public"}])
    with pytest.raises(ValueError, match="different sanitising salt"):
        run(exp, str(tmp_path / "r"), data_dir=str(tmp_path / "d"))


def test_V01_scan_records_the_sanitised_tree(repo_root, tmp_path, monkeypatch):
    from appsec_triage_bench.cli import main

    exe = tmp_path / "docker"
    exe.write_text("#!/bin/sh\nfor a; do case \"$a\" in *:/out) d=${a%%:/out};; esac; done\n"
                   "printf '{\"version\":\"2.1.0\",\"runs\":[]}' > \"$d/x.sarif\"\n")
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("ATB_DOCKER", str(exe))
    assert main(["scan", "--tool", "semgrep", "--dataset", "specs/datasets/sample.yaml",
                 "--out", str(tmp_path / "x.sarif"), "--data-dir", str(tmp_path / "d")]) == 0
    rec = json.loads((tmp_path / "x.scan.json").read_text())
    assert {"salt_sha256", "spec_sha256", "cache_key", "tree_sha256"} <= set(rec["sanitized"])


# ---------------------------------------------------------------- V-02 local tier
def test_V02_any_local_input_makes_the_whole_t3_run_local(repo_root, tmp_path):
    exp = write_exp(tmp_path, sarif=[{"path": SAMPLE_SARIF, "tier": "local"}])
    r = run(exp, str(tmp_path / "r"), data_dir=str(tmp_path / "d"))
    assert r["tier"] == "local"
    pub = json.loads((tmp_path / "r" / r["run_id"] / "publishable.json").read_text())
    assert set(pub["publishable"]) == {"manifest.json"}
    assert "results.json" in pub["local_only"] and "report.md" in pub["local_only"]
    assert "LOCAL TIER" in (tmp_path / "r" / r["run_id"] / "report.md").read_text()


def test_V02_t1_run_inherits_tier_from_scan_records(repo_root, tmp_path):
    from appsec_triage_bench.dedup.run import run as t1_run

    base = tmp_path / "base.sarif"
    base.write_text(Path("examples/sample/t1/base.semgrep.sarif").read_text())
    base.with_suffix(".scan.json").write_text(json.dumps({"tool": "codeql-cli",
                                                         "tier": "local"}))
    exp = yaml.safe_load(Path("experiments/sample-t1.yaml").read_text())
    exp["cross_tool"]["sarif"] = [str(base)]
    p = tmp_path / "t1.yaml"
    p.write_text(yaml.safe_dump(exp))
    r = t1_run(str(p), str(tmp_path / "r"), data_dir=str(tmp_path / "d"))
    assert r["tier"] == "local"
    pub = json.loads((tmp_path / "r" / r["run_id"] / "publishable.json").read_text())
    assert set(pub["publishable"]) == {"manifest.json"}


def test_V02_readme_reports_no_codeql_derived_t1_score(repo_root):
    text = Path("README.md").read_text(encoding="utf-8")
    assert "도구 간(CodeQL + Semgrep)" not in text


# ---------------------------------------------------------------- V-03 LLM budget
def _fake_transport(calls):
    def transport(url, headers, body):
        calls.append(1)
        return {"content": [{"type": "text", "text": '{"verdict": "TP", "p_tp": 0.8}'}],
                "usage": {"input_tokens": 300, "output_tokens": 20}}
    return transport


def _anthropic_exp(tmp_path):
    exp = yaml.safe_load(Path(LLM_EXP).read_text())
    for m in exp["methods"]:
        if m["id"] == "fp-llm-0shot":
            m["params"] = {"provider": "anthropic", "model": "test-model",
                           "prices": {"input": 2.0, "output": 10.0}}
    p = tmp_path / "llm.yaml"
    p.write_text(yaml.safe_dump(exp))
    return str(p)


def _opt_in(monkeypatch, calls_cap):
    monkeypatch.setenv("ATB_ALLOW_PAID_API", "1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("ATB_LLM_MAX_CALLS", str(calls_cap))
    monkeypatch.setenv("ATB_LLM_MAX_TOKENS", "10000000")
    monkeypatch.setenv("ATB_LLM_COST_CAP_USD", "100")


def test_V03_usage_is_recorded_for_the_whole_run(repo_root, tmp_path, monkeypatch):
    from appsec_triage_bench.triagers import llm

    calls: list[int] = []
    monkeypatch.setattr(llm, "_urllib_transport", _fake_transport(calls))
    _opt_in(monkeypatch, 100000)
    r = run(_anthropic_exp(tmp_path), str(tmp_path / "r"), data_dir=str(tmp_path / "d"))
    usage = r["llm_usage"]
    assert usage["calls"] == len(calls) > 0
    assert usage["input_tokens"] == 300 * len(calls)
    assert usage["usd"] == pytest.approx(len(calls) * (300 * 2 + 20 * 10) / 1e6)
    assert r["methods"]["fp-llm-0shot"]["params"]["requests"] == len(calls)


def test_V03_caps_are_cumulative_per_data_dir(repo_root, tmp_path, monkeypatch):
    from appsec_triage_bench.triagers import llm

    calls: list[int] = []
    monkeypatch.setattr(llm, "_urllib_transport", _fake_transport(calls))
    _opt_in(monkeypatch, 50)
    with pytest.raises(llm.BudgetExceeded):
        run(_anthropic_exp(tmp_path), str(tmp_path / "r"), data_dir=str(tmp_path / "d"))
    assert len(calls) == 50
    with pytest.raises(llm.BudgetExceeded):
        run(_anthropic_exp(tmp_path), str(tmp_path / "r2"), data_dir=str(tmp_path / "d"))
    assert len(calls) == 50  # no new paid call once the ledger reached the cap


# ---------------------------------------------------------------- minor
def test_m01_ndcg_at_10_percent_never_collides():
    for n in (100, 500):
        m = rank_metrics([float(i) for i in range(n)], [i % 2 for i in range(n)])
        assert {"nDCG@10", "nDCG@50", "nDCG@10%"} <= set(m) and m["nDCG@10%"] is not None


def test_m02_annotation_sheet_points_to_readable_sanitised_files(repo_root, tmp_path):
    from appsec_triage_bench.annotate import sample_items

    r = run(EXP, str(tmp_path / "r"), data_dir=str(tmp_path / "d"))
    sheet = tmp_path / "ann" / "sheet.csv"
    sample_items(str(tmp_path / "r" / r["run_id"]), str(sheet), 12, 1, str(tmp_path / "d"))
    rows = list(csv.DictReader(sheet.open()))
    for row in rows:
        f = sheet.parent / row["file"]
        assert f.is_file(), row["file"]
        assert "SampleCase" not in f.read_text()


def test_m03_extra_dependency_not_in_lock_fails(repo_root, tmp_path, monkeypatch):
    from appsec_triage_bench.pipeline import load_dataset
    from appsec_triage_bench.scan import tools
    from appsec_triage_bench.scan.runner import ScanError

    exe = tmp_path / "docker"
    exe.write_text("#!/bin/sh\nexit 0\n")
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("ATB_DOCKER", str(exe))
    ds = load_dataset("specs/datasets/sample.yaml")
    spec = tmp_path / "deps.yaml"
    spec.write_text("name: m\nversion: '1'\ntier: public\nlicense: x\n"
                    f"image: img@sha256:{'0' * 64}\ncommand: [mvn]\nlock: {tmp_path / 'l'}\n")
    m2 = tmp_path / "d" / "tools" / "m2" / "sample"
    m2.mkdir(parents=True)
    (m2 / "a.jar").write_bytes(b"a")
    tools.resolve_deps(ds, str(spec), str(tmp_path / "d"), write_lock=True)
    (m2 / "b.jar").write_bytes(b"b")
    with pytest.raises(ScanError, match="not in lock"):
        tools.resolve_deps(ds, str(spec), str(tmp_path / "d"))


CODEQL_FAKE = r'''#!/bin/sh
echo "$@" >> "$FAKE_DOCKER_LOG"
[ "$1" = "kill" ] && exit 0
w=""; prev=""
for a in "$@"; do
  case "$prev" in -v) case "$a" in *:/work) w="${a%%:/work}";; esac;; esac
  prev="$a"
done
[ -n "$FAKE_DOCKER_SLEEP" ] && sleep "$FAKE_DOCKER_SLEEP"
[ -n "$w" ] && printf '%s' '{"version":"2.1.0","runs":[]}' > "$w/result.sarif"
exit 0
'''


@pytest.fixture
def fake_codeql(repo_root, tmp_path, monkeypatch):
    from appsec_triage_bench.scan import tools

    exe = tmp_path / "docker"
    exe.write_text(CODEQL_FAKE)
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "docker.log"
    monkeypatch.setenv("ATB_DOCKER", str(exe))
    monkeypatch.setenv("FAKE_DOCKER_LOG", str(log))
    bundle = tmp_path / "bundle" / "codeql"
    bundle.mkdir(parents=True)
    monkeypatch.setattr(tools, "fetch_codeql", lambda spec, data_dir: bundle)
    m2 = tmp_path / "d" / "tools" / "m2" / "sample"
    m2.mkdir(parents=True)
    (m2 / "a.jar").write_bytes(b"a")
    tree = tmp_path / "tree"
    tree.mkdir()
    return tools, log, tree


def test_m04_codeql_scan_has_one_deadline_for_both_containers(fake_codeql, tmp_path,
                                                             monkeypatch):
    from appsec_triage_bench.pipeline import load_dataset
    from appsec_triage_bench.scan.runner import ScanError

    tools, log, tree = fake_codeql
    monkeypatch.setattr(tools, "SCAN_TIMEOUT_S", 3)
    monkeypatch.setenv("FAKE_DOCKER_SLEEP", "2")
    ds = load_dataset("specs/datasets/sample.yaml")
    with pytest.raises(ScanError, match="exceeded"):
        tools.scan_codeql(tree, tmp_path / "out" / "c.sarif", "specs/tools/codeql-cli.yaml",
                          str(tmp_path / "d"), ds)


def test_m05_anthropic_requires_model_and_prices_and_env_wording(monkeypatch):
    from appsec_triage_bench.triagers import llm

    monkeypatch.delenv("ATB_ALLOW_PAID_API", raising=False)
    with pytest.raises(llm.LLMConfigError) as exc:
        llm.LLMZeroShot(provider="anthropic", model="m", prices={"input": 1, "output": 1})
    assert ".env" not in str(exc.value) and "environment variable" in str(exc.value)
    _opt_in(monkeypatch, 10)
    with pytest.raises(llm.LLMConfigError, match="model"):
        llm.LLMZeroShot(provider="anthropic", prices={"input": 1, "output": 1})
    with pytest.raises(llm.LLMConfigError, match="prices"):
        llm.LLMZeroShot(provider="anthropic", model="m")


def test_m06_stability_excludes_rename_and_fallbacks_and_reports_per_op(repo_root, tmp_path):
    from appsec_triage_bench.dedup.run import run as t1_run

    r = t1_run("experiments/sample-t1.yaml", str(tmp_path), data_dir=str(tmp_path / "d"))
    t = r["temporal"]
    assert "none" not in t["ops"]  # every sample case gets its perturbation
    assert t["ops"].get("reorder-methods", 0) > 0
    fs = t["fingerprint_stability"]
    assert set(fs["overall_ops"]) .isdisjoint({"rename-local", "none", "remove-file"})
    assert "rename-local" in fs["supplementary"]
    for m in t["methods"].values():
        assert "by_op" in m and "insert-lines" in m["by_op"]


def test_m07_tracking_reports_state_and_pair_accuracy():
    from appsec_triage_bench.dedup.core import tracking_metrics

    # gold: r1↔b1 matched. predicted: r1↔b2 (wrong partner, right state), b1 absent.
    m = tracking_metrics({"r1": "b2"}, {"r1": "b1"}, ["b1", "b2"], ["r1"])
    # b1: gold matched, predicted absent; b2: gold absent, predicted matched; r1: matched both.
    assert m["state_accuracy"] == pytest.approx(1 / 3)
    assert m["pair_accuracy"] == pytest.approx(0.0)  # r1 has the wrong partner


def test_m10_t1_run_id_uses_normalised_findings_and_writes_manifest(repo_root, tmp_path):
    from appsec_triage_bench.dedup.run import run as t1_run

    exp = yaml.safe_load(Path("experiments/sample-t1.yaml").read_text())
    copy = tmp_path / "base-reformatted.sarif"
    copy.write_text(json.dumps(json.loads(
        Path("examples/sample/t1/base.semgrep.sarif").read_text()), indent=4))
    a = t1_run("experiments/sample-t1.yaml", str(tmp_path / "a"), data_dir=str(tmp_path / "d"))
    exp["temporal"]["base_sarif"] = str(copy)
    exp["cross_tool"]["sarif"][0] = str(copy)
    p = tmp_path / "t1.yaml"
    p.write_text(yaml.safe_dump(exp))
    b = t1_run(str(p), str(tmp_path / "b"), data_dir=str(tmp_path / "d"))
    assert a["run_id"] == b["run_id"]
    m = json.loads((tmp_path / "a" / a["run_id"] / "manifest.json").read_text())
    assert m["code_sha256"] and m["dataset_verified"]


def test_m12_ci_reruns_all_samples_and_codeql_adapter_is_tested(fake_codeql, tmp_path):
    from appsec_triage_bench.pipeline import load_dataset

    ci = Path(".github/workflows/ci.yml").read_text()
    assert "sample-t1.yaml" in ci and "sample-llm-mock.yaml" in ci
    tools, log, tree = fake_codeql
    ds = load_dataset("specs/datasets/sample.yaml")
    out = tmp_path / "out" / "c.sarif"
    tools.scan_codeql(tree, out, "specs/tools/codeql-cli.yaml", str(tmp_path / "d"), ds)
    lines = log.read_text().splitlines()
    assert len(lines) == 2 and all("--network none" in x for x in lines)
    assert all("/root/.m2/repository" in x and ":/src:ro" in x for x in lines)
    assert not (out.parent / "c.codeql-work" / "m2").exists()  # dependency copy removed
