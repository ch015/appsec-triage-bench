"""Offline tests for v0.2: scan adapters (fake docker), T1, T2, LLM providers, annotation."""

from __future__ import annotations

import csv
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from appsec_triage_bench.annotate import agreement, cohen_kappa, sample_items
from appsec_triage_bench.dedup.core import (
    ari,
    cluster,
    cluster_metrics,
    fingerprints,
    track,
    tracking_metrics,
)
from appsec_triage_bench.dedup.perturb import method_blocks, revise
from appsec_triage_bench.model import Finding
from appsec_triage_bench.pipeline import run
from appsec_triage_bench.scan.runner import ContainerRun, Mount, ScanError, run_container
from appsec_triage_bench.scoring.rank import level_score, rank_metrics
from appsec_triage_bench.triagers import llm
from appsec_triage_bench.triagers.rule import CodeView, Example

DIGEST = "img@sha256:" + "0" * 64


def finding(fid, uri="src/A.java", line=1, rule="R", tool="t", cwe=(89,), level="warning",
            fps=None):
    return Finding(finding_id=fid, tool=tool, tool_version="1", run_index=0, result_index=0,
                   tier="public", rule_id=rule, rule_name=None, cwe=list(cwe), kind="fail",
                   level=level, level_source="result", rank=-1.0, uri=uri,
                   uri_base_id=None, start_line=line, end_line=line, start_col=None,
                   snippet_sha256=None, logical_location=None, flow_length=0, message=None,
                   fingerprints=fps or {})


# ---------------------------------------------------------------- container runner
FAKE_DOCKER = r'''#!/bin/sh
# Records its arguments; for a scan, writes a minimal SARIF into the /out mount.
echo "$@" >> "$FAKE_DOCKER_LOG"
[ "$1" = "run" ] && [ -n "$FAKE_DOCKER_SLEEP" ] && sleep "$FAKE_DOCKER_SLEEP"
out=""; prev=""
for a in "$@"; do
  case "$prev" in -v) case "$a" in *:/out) out="${a%%:/out}";; esac;; esac
  prev="$a"
done
if [ -n "$out" ]; then
  printf '%s' '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fake"}},"results":[]}]}' \
    > "$out/x.sarif"
fi
exit ${FAKE_DOCKER_EXIT:-0}
'''


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    exe = tmp_path / "docker"
    exe.write_text(FAKE_DOCKER)
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "docker.log"
    monkeypatch.setenv("ATB_DOCKER", str(exe))
    monkeypatch.setenv("FAKE_DOCKER_LOG", str(log))
    return log


def test_container_jobs_are_pinned_offline_and_read_only(tmp_path, fake_docker):
    src = tmp_path / "src"
    src.mkdir()
    job = ContainerRun(image=DIGEST, command=["tool", "--x"],
                       mounts=[Mount(src, "/src"), Mount(tmp_path, "/out", read_only=False)])
    argv = job.argv("docker")
    assert argv[:3] == ["docker", "run", "--rm"] and argv[3] == "--name"
    assert argv[4].startswith("atb-") and argv[5:7] == ["--network", "none"]
    assert f"{src.resolve()}:/src:ro" in argv and f"{tmp_path.resolve()}:/out" in argv
    with pytest.raises(ScanError, match="digest"):
        ContainerRun(image="semgrep/semgrep:latest", command=[]).argv("docker")
    info = run_container(job, timeout_s=30)
    assert info["network"] is False
    assert "--network none" in fake_docker.read_text()


def test_container_failure_and_missing_cli(tmp_path, fake_docker, monkeypatch):
    monkeypatch.setenv("FAKE_DOCKER_EXIT", "3")
    with pytest.raises(ScanError, match="exit 3"):
        run_container(ContainerRun(image=DIGEST, command=["x"]), timeout_s=30)
    monkeypatch.delenv("ATB_DOCKER")
    monkeypatch.setenv("PATH", str(tmp_path / "nowhere"))
    with pytest.raises(ScanError, match="no container CLI"):
        run_container(ContainerRun(image=DIGEST, command=["x"]), timeout_s=30)


def test_semgrep_adapter_mounts_rules_and_records(repo_root, tmp_path, fake_docker):
    from appsec_triage_bench.scan.tools import scan_semgrep

    tree = tmp_path / "tree"
    tree.mkdir()
    out = tmp_path / "scans" / "x.sarif"
    rec = scan_semgrep(tree, out, "specs/tools/semgrep-ce.yaml", repo_root)
    args = fake_docker.read_text()
    assert "--metrics=off" in args and "/rules/0/java-servlet-security.yaml" in args
    assert "--network none" in args and "semgrep/semgrep:1.186.0@sha256:" in args
    assert rec["sarif_sha256"] and json.loads(out.with_suffix(".scan.json").read_text())["tier"]


def test_deps_lock_mismatch_is_an_error(repo_root, tmp_path, fake_docker, monkeypatch):
    from appsec_triage_bench.pipeline import load_dataset
    from appsec_triage_bench.scan import tools

    ds = load_dataset("specs/datasets/sample.yaml")
    spec = tmp_path / "deps.yaml"
    spec.write_text(f"name: m\nversion: '1'\ntier: public\nlicense: x\nimage: {DIGEST}\n"
                    f"command: [mvn]\nlock: {tmp_path / 'lock.json'}\n")
    m2 = tmp_path / "d" / "tools" / "m2" / "sample"
    m2.mkdir(parents=True)
    (m2 / "a.jar").write_bytes(b"one")
    tools.resolve_deps(ds, str(spec), str(tmp_path / "d"), write_lock=True)
    assert tools.resolve_deps(ds, str(spec), str(tmp_path / "d"))["files"] == 1
    (m2 / "a.jar").write_bytes(b"two")
    with pytest.raises(ScanError, match="differs from lock"):
        tools.resolve_deps(ds, str(spec), str(tmp_path / "d"))
    assert "--network" not in fake_docker.read_text().splitlines()[-1]  # deps step uses network


# ---------------------------------------------------------------- perturbations
JAVA = """package p;

import x.Y;

public class Case1 {

    @Override
    public void doGet(Req request, Resp response) {
        doPost(request, response);
    }

    @Override
    public void doPost(Req request, Resp response) {
        String bar = request.getParameter("a");
        sink(bar);
    }
}
"""


def test_insert_and_reorder_line_maps():
    ins = revise("Case1", JAVA, "insert-lines")
    new = ins.text.split("\n")
    for old, nl in ins.line_map.items():
        assert JAVA.split("\n")[old - 1] == new[nl - 1]
    assert ins.line_map[15] == 18
    assert method_blocks(JAVA) == [(6, 9), (11, 15)]
    ro = revise("Case1", JAVA, "reorder-methods")
    rn = ro.text.split("\n")
    for old, nl in ro.line_map.items():
        assert JAVA.split("\n")[old - 1] == rn[nl - 1]
    assert ro.line_map[15] < ro.line_map[9]


def test_remove_rename_and_add_vulnerability():
    assert revise("Case1", JAVA, "remove-file").text is None
    rn = revise("Case1", JAVA, "rename-local")
    assert "barRenamed" in rn.text and rn.text.count("\n") == JAVA.count("\n")
    donor = JAVA.replace("Case1", "Case2")
    add = revise("Case1", JAVA, "add-vulnerability", ("Case2", donor))
    (s, e, who), = add.new_ranges
    lines = add.text.split("\n")
    assert who == "Case2" and lines[s - 1].startswith("class Case2Composite")
    assert all(add.line_map[i] == i for i in range(1, 17))


# ---------------------------------------------------------------- T1 metrics and methods
def test_cluster_metrics_by_hand():
    gold = {"a": "1", "b": "1", "c": "2", "d": "3"}
    pred = {"a": "x", "b": "x", "c": "x", "d": "y"}
    m = cluster_metrics(pred, gold, tp_ids={"a", "b"})
    assert m["pairwise_P"] == pytest.approx(1 / 3) and m["pairwise_R"] == 1.0
    assert m["B3_P"] == pytest.approx((2 / 3 + 2 / 3 + 1 / 3 + 1) / 4)
    assert m["B3_R"] == 1.0
    assert m["over_merged_clusters"] == 1 and m["tp_masking_clusters"] == 1
    assert ari(gold, gold) == 1.0
    assert m["reduction_ratio"] == pytest.approx(0.5)


def test_loc_cwe_merges_across_tools_and_exact_does_not():
    fs = [finding("a", line=10, tool="s"), finding("b", line=12, tool="c"),
          finding("c", line=40, tool="s"), finding("d", line=11, tool="s", cwe=(79,))]
    fps = fingerprints(fs, lambda f: "x")
    loc = cluster("dd-loc-cwe", fs, fps, window=5)
    assert loc["a"] == loc["b"] != loc["c"] and loc["d"] != loc["a"]
    ex = cluster("dd-exact", fs, fps, window=5)
    assert len(set(ex.values())) == 4


def test_tracking_own_fingerprint_survives_line_shift():
    base = [finding("b1", line=10), finding("b2", line=20, rule="S")]
    rev = [finding("r1", line=13), finding("r3", line=30, rule="N")]
    text = {10: "sink(bar);", 13: "sink(bar);", 20: "x();", 30: "y();"}
    fb = fingerprints(base, lambda f: text[f.start_line])
    fr = fingerprints(rev, lambda f: text[f.start_line])
    gold = {"r1": "b1"}
    exact = tracking_metrics(track("dd-exact", base, rev, fb, fr, 5), gold, ["b1", "b2"],
                             ["r1", "r3"])
    fp = tracking_metrics(track("dd-fp", base, rev, fb, fr, 5), gold, ["b1", "b2"],
                          ["r1", "r3"])
    assert fp["tracking_accuracy"] == 1.0 and exact["tracking_accuracy"] == 0.5


def test_native_fingerprint_preferred_but_scoped_by_file():
    a = finding("a", fps={"k": "1"})
    b = finding("b", line=99, fps={"k": "1"})
    c = finding("c", uri="src/B.java", fps={"k": "1"})  # same content hash, other file
    fps = fingerprints([a, b, c], lambda f: None)
    assert fps["a"] == fps["b"] and fps["a"].startswith("native:")
    assert fps["c"] != fps["a"]


def test_t1_sample_run(repo_root, tmp_path):
    from appsec_triage_bench.dedup.run import run as t1_run

    r1 = t1_run("experiments/sample-t1.yaml", str(tmp_path / "a"), data_dir=str(tmp_path))
    r2 = t1_run("experiments/sample-t1.yaml", str(tmp_path / "b"), data_dir=str(tmp_path))
    assert (tmp_path / "a" / r1["run_id"] / "results.json").read_bytes() == (
        tmp_path / "b" / r2["run_id"] / "results.json").read_bytes()
    t = r1["temporal"]
    assert t["gold_matched"] > 0 and t["gold_new"] > 0 and t["gold_absent"] > 0
    acc = {m: v["tracking_accuracy"] for m, v in t["methods"].items()}
    assert acc["dd-fp"] > acc["dd-exact"] > acc["dd-none"]
    comp = r1["composite"]["methods"]
    assert comp["dd-none"]["over_merged_clusters"] == 0
    assert comp["dd-loc-cwe"]["B3_F1"] is not None


def test_t1_records_are_reproducible(repo_root, tmp_path):
    from appsec_triage_bench.dedup.run import prepare
    from appsec_triage_bench.pipeline import load_dataset

    ds = load_dataset("specs/datasets/sample.yaml")
    prepare(ds, str(tmp_path / "rec"), str(tmp_path / "d"), seed=20261130)
    for name in ("temporal.record.json", "composite.record.json"):
        assert (tmp_path / "rec" / name).read_bytes() == (
            Path("examples/sample/t1") / name).read_bytes(), name


# ---------------------------------------------------------------- T2
def test_rank_metrics_by_hand():
    m = rank_metrics([0.9, 0.8, 0.7, 0.1], [1, 0, 1, 0])
    assert m["AP"] == pytest.approx((1 + 2 / 3) / 2)
    assert m["Effort@Recall80"] == pytest.approx(3 / 4)
    assert m["tie_samples"] == 0
    tied = rank_metrics([0.0] * 4, [1, 0, 1, 0], seed=1, tie_samples=500)
    assert 0.4 < tied["AP"] < 0.9 and tied["tie_samples"] == 500
    assert level_score("error", -1.0) > level_score("warning", 99.0)


# ---------------------------------------------------------------- LLM
def example(src="String q = \"a\" + p;\nrun(q);\n", line=2):
    return Example(finding("e", line=line), CodeView(src, {}), 1)


def test_parse_response():
    assert llm.parse_response('ok {"verdict": "FP", "p_tp": 0.2}')["verdict"] == "FP"
    assert llm.parse_response("no json") is None
    assert llm.parse_response('{"verdict": "TP", "p_tp": 3}') is None


def test_mock_provider_is_strict(tmp_path):
    fx = tmp_path / "f.jsonl"
    fx.write_text("")
    m = llm.LLMZeroShot(provider="mock", fixture=str(fx))
    with pytest.raises(KeyError, match="no response"):
        m.decide(example())


def test_real_provider_needs_explicit_opt_in_and_caps(monkeypatch):
    for k in ("ATB_ALLOW_PAID_API", "ANTHROPIC_API_KEY", "ATB_LLM_MAX_CALLS"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(llm.LLMConfigError, match="disabled"):
        llm.LLMZeroShot(provider="anthropic", model="m", prices={"input": 2, "output": 10})
    monkeypatch.setenv("ATB_ALLOW_PAID_API", "1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "replace-me-not-a-real-key")
    monkeypatch.setenv("ATB_LLM_MAX_CALLS", "1")
    monkeypatch.setenv("ATB_LLM_MAX_TOKENS", "10000")
    monkeypatch.setenv("ATB_LLM_COST_CAP_USD", "1")
    with pytest.raises(llm.LLMConfigError, match="ANTHROPIC_API_KEY"):
        llm.LLMZeroShot(provider="anthropic", model="m", prices={"input": 2, "output": 10})
    monkeypatch.delenv("ATB_LLM_COST_CAP_USD")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    with pytest.raises(llm.LLMConfigError, match="ATB_LLM_COST_CAP_USD"):
        llm.LLMZeroShot(provider="anthropic", model="m", prices={"input": 2, "output": 10})


def test_budget_stops_calls_before_they_happen():
    calls = []

    def transport(url, headers, body):
        calls.append(json.loads(body))
        return {"content": [{"type": "text", "text": '{"verdict": "TP", "p_tp": 0.9}'}],
                "usage": {"input_tokens": 100, "output_tokens": 10}}

    budget = llm.Budget(max_calls=1, max_tokens=100000, max_usd=1.0, usd_per_mtok_in=2,
                        usd_per_mtok_out=10)
    env = {"ATB_ALLOW_PAID_API": "1", "ANTHROPIC_API_KEY": "test-key"}
    prov = llm.AnthropicProvider(budget, transport=transport, env=env)
    m = llm.LLMZeroShot(_provider=prov, model="m")
    assert m.decide(example())["decision"] == "keep"
    assert len(calls) == 1 and "metadata_prompt_version" not in calls[0]
    assert budget.usd == pytest.approx((100 * 2 + 10 * 10) / 1e6)
    with pytest.raises(llm.BudgetExceeded, match="call cap"):
        m.decide(example(src="other code\nrun(q);\n"))
    tight = llm.Budget(max_calls=9, max_tokens=100000, max_usd=1e-9, usd_per_mtok_in=2,
                       usd_per_mtok_out=10)
    with pytest.raises(llm.BudgetExceeded, match="cost cap"):
        llm.AnthropicProvider(tight, transport=transport, env=env).complete(
            llm.build_request(example(), model="m", radius=3, max_tokens=50))


def test_sample_llm_mock_run_and_fixture(repo_root, tmp_path):
    r = run("experiments/sample-llm-mock.yaml", str(tmp_path), data_dir=str(tmp_path / "d"))
    m = r["methods"]["fp-llm-0shot"]
    assert m["params"]["provider"] == "mock" and m["p_tp_missing"] > 0
    assert "rk-fp-score[fp-llm-0shot]" in r["ranking"]
    assert r["leakage"]["null_tool"]["fp-llm-0shot"]["J"] is None
    proc = subprocess.run([sys.executable, "scripts/make_llm_fixture.py", "--check"],
                          capture_output=True, text=True, env={**os.environ})
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------- annotation
def test_annotation_sheet_hides_gold_and_kappa(repo_root, tmp_path):
    r = run("experiments/sample-fp-rule.yaml", str(tmp_path / "r"), data_dir=str(tmp_path))
    sheet = tmp_path / "s.csv"
    n = sample_items(str(tmp_path / "r" / r["run_id"]), str(sheet), 12, 1)
    rows = list(csv.DictReader(sheet.open()))
    assert n == len(rows) > 0 and all(row["label"] == "" for row in rows)
    assert "TP" not in sheet.read_text().replace("TP_", "")  # gold not in the sheet
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    for path, labels in ((a, "TP"), (b, "FP")):
        with path.open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=rows[0].keys())
            w.writeheader()
            for i, row in enumerate(rows):
                w.writerow({**row, "label": labels if i % 2 else "TP"})
    res = agreement(str(a), str(b))
    assert res["complete"] and res["raw_agreement"] == pytest.approx(
        sum(1 for i in range(len(rows)) if not i % 2) / len(rows))
    assert cohen_kappa(["TP", "FP"], ["TP", "FP"]) == 1.0
    assert agreement(str(sheet), str(sheet))["complete"] is False


def test_local_tier_sarif_is_never_exported(repo_root, tmp_path):
    import yaml

    exp = yaml.safe_load(Path("experiments/sample-fp-rule.yaml").read_text())
    exp["sarif"][0]["tier"] = "local"
    p = tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump(exp))
    r = run(str(p), str(tmp_path / "r"), data_dir=str(tmp_path / "d"))
    (info,) = r["public_export"].values()
    assert info == {"skipped": "local tier: not published"}
    assert not (tmp_path / "r" / r["run_id"] / "public").exists()


def test_timed_out_container_is_killed_by_name(tmp_path, fake_docker, monkeypatch):
    monkeypatch.setenv("FAKE_DOCKER_SLEEP", "5")
    job = ContainerRun(image=DIGEST, command=["slow"])
    with pytest.raises(ScanError, match="killed"):
        run_container(job, timeout_s=1)
    calls = fake_docker.read_text().splitlines()
    assert calls[-1] == f"kill {job.name}"
