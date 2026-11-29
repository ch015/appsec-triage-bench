import json

import pytest

from appsec_triage_bench.cli import main
from appsec_triage_bench.pipeline import run

EXP = "experiments/sample-fp-rule.yaml"


@pytest.mark.parametrize("phase", ["dev", "test"])
def test_sample_run_is_deterministic(repo_root, tmp_path, phase):
    r1 = run(EXP, str(tmp_path / "a"), phase=phase, data_dir=str(tmp_path / "d"))
    r2 = run(EXP, str(tmp_path / "b"), phase=phase, data_dir=str(tmp_path / "d"))
    assert r1["run_id"] == r2["run_id"]
    suffix = "test" if phase == "test" else "dev-cv"
    for name in ("results.json", "report.md", "findings.jsonl", "gold.jsonl", "split.json",
                 f"decisions/fp-feat-lr.{suffix}.jsonl", "public/fixture-sast.public.sarif",
                 "publishable.json"):
        a = (tmp_path / "a" / r1["run_id"] / name).read_bytes()
        b = (tmp_path / "b" / r2["run_id"] / name).read_bytes()
        assert a == b, name


def test_sample_run_content(repo_root, tmp_path):
    r = run(EXP, str(tmp_path), phase="test", data_dir=str(tmp_path / "d"))
    assert r["dataset"]["cases"] == 288
    assert r["sanitize"]["clues"]["strict_total"] == 0
    assert r["sanitize"]["line_count_mismatches"] == []
    assert r["split"]["near_dup_pairs_crossing_split"] == 0
    assert set(r["methods"]) == {"fp-keep-all", "fp-tool-level", "fp-rule-prior", "fp-feat-lr"}
    keep = r["methods"]["fp-keep-all"]["metrics"]
    assert keep["FPRR"] == 0 and keep["TPLR"] == 0 and keep["MCC"] is None
    assert r["methods"]["fp-keep-all"]["brier"] is None
    assert r["methods"]["fp-rule-prior"]["brier"] is not None
    labels = r["labels"]
    assert labels["none"] == {"out-of-scope": 3}
    assert labels["dev"]["incidental"] + labels["test"]["incidental"] > 0
    assert all(v["residue"]["hits"] == 0 for v in r["public_export"].values())
    assert len(r["comparisons"]) == 3 and all(c["p_holm"] is not None for c in r["comparisons"])
    norm = r["normalize"]["examples/sample/scan/fixture-sast.sarif"]
    assert norm["level_source"]["override"] == 2 and norm["level_source"]["kind-not-fail"] == 1
    manifest = json.loads((tmp_path / r["run_id"] / "manifest.json").read_text())
    assert manifest["run_id"] == r["run_id"] and manifest["llm"] is None
    text = json.dumps(manifest)
    assert str(repo_root) not in text  # no absolute local paths


def test_cli_run_and_methods(repo_root, tmp_path, capsys):
    assert main(["methods"]) == 0
    assert "fp-feat-lr" in capsys.readouterr().out
    assert main(["run", EXP, "--results-dir", str(tmp_path), "--data-dir", str(tmp_path)]) == 0
    assert "| fp-rule-prior |" in capsys.readouterr().out


def test_cli_reports_missing_dataset(repo_root, tmp_path, capsys):
    assert main(["run", "experiments/v0.1-fp-rule.yaml", "--results-dir", str(tmp_path),
                 "--data-dir", str(tmp_path / "empty")]) == 2
    assert "atb fetch" in capsys.readouterr().err
