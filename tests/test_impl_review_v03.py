"""Regression tests for the v0.3 implementation review (IMPL-REVIEW-v0.3, V-01..m-11)."""

import gzip
import json
import re
import tomllib
from datetime import date
from pathlib import Path

import pytest

from appsec_triage_bench.cli import main
from appsec_triage_bench.triage import inputs as tinputs
from appsec_triage_bench.triage.run import Options, triage

ROOT = Path(__file__).resolve().parents[1]


def res(rule, uri, line, *, cwe=None, level="warning", msg="m", props=None):
    r = {"ruleId": rule, "level": level, "message": {"text": msg},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                             "region": {"startLine": line}}}]}
    p = dict(props or {})
    if cwe:
        p["tags"] = [f"CWE-{c}" for c in cwe]
    if p:
        r["properties"] = p
    return r


def sarif(path, tool, results, rules=None):
    path.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": tool, "rules": rules or []}}, "results": results}]}))
    return str(path)


def run(tmp_path, files, repo, out, **kw):
    return triage(Options(sarif=files, out_dir=str(tmp_path / out),
                          repo=str(repo) if repo else None, today=date(2026, 12, 3), **kw))


def write(p, lines):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n")


# ---------------------------------------------------------------- V-01
def test_v01_new_vuln_matched_as_only_counterpart_still_fails_the_gate(tmp_path):
    v1, v2 = tmp_path / "v1", tmp_path / "v2"
    body = [f"x{i} = {i}" for i in range(140)]
    b1 = list(body)
    b1[4] = 'subprocess.check_output("ls " + name, shell=True)'
    write(v1 / "app.py", b1)
    b2 = list(body)
    b2[4] = 'subprocess.check_output(["ls", name])'           # the old one is fixed
    b2[132] = "subprocess.call(cmd, shell=True)"             # a new one elsewhere
    write(v2 / "app.py", b2)
    s1 = sarif(tmp_path / "1.sarif", "Bandit", [res("B602", "app.py", 5, cwe=[78],
                                                    props={"issue_severity": "HIGH"})])
    s2 = sarif(tmp_path / "2.sarif", "Bandit", [res("B602", "app.py", 133, cwe=[78],
                                                    props={"issue_severity": "HIGH"})])
    run(tmp_path, [s1], v1, "o1")
    doc, code, _ = run(tmp_path, [s2], v2, "o2", baseline=str(tmp_path / "o1"),
                       fail_on="medium")
    i = doc["issues"][0]
    assert code == 1 and doc["gate"]["breaching"] == [i["issue_id"]]
    assert i["gate_new"] is True


def test_v01_severity_rise_and_new_kev_entry_fail_the_gate(tmp_path):
    repo = tmp_path / "r"
    write(repo / "requirements.txt", ["libx==1.0"])
    msg = "Package: libx\nInstalled Version: 1.0\nFixed Version: 1.2"

    def sca(name, sev):
        return sarif(tmp_path / name, "Trivy", [res("CVE-2026-0001", "requirements.txt", 1,
                                                    msg=msg)],
                     [{"id": "CVE-2026-0001", "properties": {"security-severity": sev}}])
    run(tmp_path, [sca("a.sarif", "4.0")], repo, "o1")
    doc, code, _ = run(tmp_path, [sca("b.sarif", "9.8")], repo, "o2",
                       baseline=str(tmp_path / "o1"), fail_on="high")
    assert doc["issues"][0]["baseline_state"] == "updated" and code == 1
    # a CVE that newly appears in the KEV catalog raises the bucket: gated as well
    run(tmp_path, [sca("c.sarif", "6.0")], repo, "o3")
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}))
    doc, code, _ = run(tmp_path, [sca("c.sarif", "6.0")], repo, "o4",
                       baseline=str(tmp_path / "o3"), kev=str(kev), fail_on="high")
    assert doc["issues"][0]["baseline_state"] == "unchanged" and code == 1


def test_v01_a_pure_line_shift_is_still_not_gated(tmp_path):
    v1, v2 = tmp_path / "v1", tmp_path / "v2"
    write(v1 / "app.py", ["a", "eval(x)", "b"])
    write(v2 / "app.py", ["new", "new", "a", "eval(x)", "b"])
    s1 = sarif(tmp_path / "1.sarif", "T", [res("E", "app.py", 2, cwe=[94], level="error")])
    s2 = sarif(tmp_path / "2.sarif", "T", [res("E", "app.py", 4, cwe=[94], level="error")])
    run(tmp_path, [s1], v1, "o1")
    doc, code, _ = run(tmp_path, [s2], v2, "o2", baseline=str(tmp_path / "o1"),
                       fail_on="low")
    assert doc["issues"][0]["gate_new"] is False and code == 0


# ---------------------------------------------------------------- V-02
def test_v02_ci_really_runs_triage_checks():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "atb triage" in ci
    assert "cmp " in ci and 'test "$rc" = 1' in ci and 'test "$rc" = 2' in ci


# ---------------------------------------------------------------- m-01
@pytest.mark.parametrize("mutate", [
    lambda r: r.update(locations=["x"]),
    lambda r: r.update(partialFingerprints=[1]),
    lambda r: r["locations"][0].update(physicalLocation="x"),
    lambda r: r["locations"][0]["physicalLocation"].update(region=[1]),
    lambda r: r.update(fingerprints="abc"),
    lambda r: r.update(codeFlows={"a": 1}),
])
def test_m01_malformed_structures_are_input_errors(tmp_path, capsys, mutate):
    r = res("R", "a.py", 1)
    mutate(r)
    s = sarif(tmp_path / "x.sarif", "T", [r])
    assert main(["triage", "--sarif", s, "--out-dir", str(tmp_path / "o")]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and "x.sarif" in err


def test_m01_a_string_tags_value_is_one_tag_not_characters(tmp_path):
    r = res("R", "a.py", 1, props={"tags": "vulnerability"})
    doc, _, _ = run(tmp_path, [sarif(tmp_path / "x.sarif", "T", [r])], None, "o")
    assert doc["issues"][0]["kind"] == "sca"


def test_m01_unexpected_errors_are_exit_3_not_the_gate_code(tmp_path, capsys, monkeypatch):
    from appsec_triage_bench.triage import run as trun

    def boom(_opt):
        raise ZeroDivisionError("x")
    monkeypatch.setattr(trun, "triage", boom)
    s = sarif(tmp_path / "x.sarif", "T", [])
    assert main(["triage", "--sarif", s, "--out-dir", str(tmp_path / "o")]) == 3
    assert "internal error" in capsys.readouterr().err


# ---------------------------------------------------------------- m-02
RUFF_PREFIX = "file:///home/user/proj/"


def test_m02_ruff_and_bandit_merge_by_rule_equivalence_and_warn(tmp_path):
    repo = tmp_path / "proj"
    write(repo / "tests" / "test_a.py", ["import subprocess", "def f(x):", "    assert x",
                                         "    subprocess.call(x, shell=True)"])
    # the real Ruff 0.17.6 shape: level "error" and problem.severity "error" on every rule
    ruff_rules = [{"id": r, "defaultConfiguration": {"level": "error"},
                   "properties": {"id": r, "kind": "flake8-bandit",
                                  "problem.severity": "error"}} for r in ("S101", "S602")]
    ruff = sarif(tmp_path / "ruff.sarif", "ruff", [
        res("S101", RUFF_PREFIX + "tests/test_a.py", 3, level="error"),
        res("S602", RUFF_PREFIX + "tests/test_a.py", 4, level="error")], ruff_rules)
    bandit = sarif(tmp_path / "bandit.sarif", "Bandit", [
        res("B101", "tests/test_a.py", 3, cwe=[703], props={"issue_severity": "LOW"}),
        res("B602", "tests/test_a.py", 4, cwe=[78], props={"issue_severity": "HIGH"})])
    doc, _, _ = run(tmp_path, [ruff, bandit], repo, "o", strip_prefix=["/home/user/proj"])
    assert doc["summary"]["issues"] == 2 and doc["summary"]["multi_tool_issues"] == 2
    assert any("no CWE" in w and "ruff" in w for w in doc["warnings"])
    assert next(i for i in doc["issues"]
                if "S101" in {m["rule_id"] for m in i["members"]})["priority"]["bucket"] \
        in ("low", "info")


# ---------------------------------------------------------------- m-03
def test_m03_moved_file_keeps_its_issues(tmp_path):
    v1, v2 = tmp_path / "v1", tmp_path / "v2"
    lines = ["import hashlib", "h = hashlib.md5(b)"]
    write(v1 / "requests" / "auth.py", lines)
    write(v2 / "src" / "requests" / "auth.py", lines)
    r = {"cwe": [328], "props": {"issue_severity": "HIGH"}}
    s1 = sarif(tmp_path / "1.sarif", "Bandit", [res("B324", "requests/auth.py", 2, **r)])
    s2 = sarif(tmp_path / "2.sarif", "Bandit", [res("B324", "src/requests/auth.py", 2, **r)])
    run(tmp_path, [s1], v1, "o1")
    doc, code, _ = run(tmp_path, [s2], v2, "o2", baseline=str(tmp_path / "o1"),
                       fail_on="medium")
    i = doc["issues"][0]
    assert i["baseline_state"] == "updated" and "moved from requests/auth.py" in i["state_note"]
    assert doc["absent"] == [] and code == 0


# ---------------------------------------------------------------- m-04
def test_m04_markdown_why_shows_the_direction_of_fp_signals(tmp_path):
    repo = tmp_path / "r"
    write(repo / "a.py", ["x"])
    s = sarif(tmp_path / "x.sarif", "Bandit", [res("B1", "a.py", 1, props={
        "issue_confidence": "HIGH", "issue_severity": "HIGH"})])
    run(tmp_path, [s], repo, "o")
    md = (tmp_path / "o" / "report.md").read_text()
    assert "FP −0.6: a tool reports high confidence" in md


# ---------------------------------------------------------------- m-05
def test_m05_constraints_file_matches_the_lock_and_example_pins_a_commit():
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    pinned = {p["name"]: p["version"] for p in lock["package"]}
    cons = (ROOT / "constraints.txt").read_text()
    rows = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([^\s;]+)", cons, re.M))
    for name in ("pyyaml", "jsonschema", "attrs", "referencing", "rpds-py",
                 "jsonschema-specifications"):
        assert rows[name] == pinned[name]
    ex = (ROOT / "docs" / "examples" / "github-actions-triage.yml").read_text()
    assert "@v0.3.0" not in ex
    assert re.search(r"appsec-triage-bench@[0-9a-f]{40}", ex)
    assert "--constraints" in (ROOT / "README.md").read_text()


# ---------------------------------------------------------------- m-06
def test_m06_documented_numbers_agree():
    triage_md = (ROOT / "docs" / "triage.md").read_text()
    readme = (ROOT / "README.md").read_text()
    assert "1,029 Bandit results are" not in triage_md
    assert "0.523 (docs/triage.md와 같음)" not in readme
    assert "pre-commit" in (ROOT / "docs" / "real-world-validation.md").read_text()
    assert "are\nnot published by this repository" not in (ROOT / "NOTICE").read_text()


# ---------------------------------------------------------------- m-07
def test_m07_gzip_is_read_with_a_bound(tmp_path, monkeypatch):
    raw = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "T"}},
                                                    "results": []}]}).encode()
    gz = tmp_path / "a.sarif.gz"
    gz.write_bytes(gzip.compress(raw + b" " * 5000))

    def no_full(_b):
        raise AssertionError("gzip.decompress reads everything first")
    monkeypatch.setattr(tinputs.gzip, "decompress", no_full)
    tinputs.read_sarif(gz)
    monkeypatch.setattr(tinputs, "MAX_INPUT_BYTES", 1000)
    with pytest.raises(tinputs.InputError, match="limit"):
        tinputs.read_sarif(gz)


# ---------------------------------------------------------------- m-08
def test_m08_triage_json_does_not_keep_local_absolute_paths(tmp_path):
    repo = tmp_path / "proj"
    write(repo / "a.py", ["x"])
    s = sarif(tmp_path / "x.sarif", "ruff", [res("S1", f"file://{repo.resolve()}/a.py", 1)])
    run(tmp_path, [s], repo, "o")
    text = (tmp_path / "o" / "triage.json").read_text()
    assert str(repo.resolve()) not in text


# ---------------------------------------------------------------- m-10
def test_m10_semgrep_tree_scan_uses_all_own_rules_and_warns_on_zero_files(
        repo_root, tmp_path, monkeypatch, capsys):
    import stat
    exe = tmp_path / "docker"
    exe.write_text('#!/bin/sh\necho "$@" >> "$LOG"\nfor a in "$@"; do case "$a" in '
                   '*:/out) d="${a%%:/out}"; printf \'%s\' \'{"version":"2.1.0","runs":'
                   '[{"tool":{"driver":{"name":"S"}},"results":[]}]}\' > "$d/x.sarif";; '
                   'esac; done\necho "Ran 13 rules on 0 files: 0 findings." >&2\n')
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("ATB_DOCKER", str(exe))
    monkeypatch.setenv("LOG", str(tmp_path / "log"))
    tree = tmp_path / "tree"
    tree.mkdir()
    assert main(["scan", "--tool", "semgrep", "--tree", str(tree), "--out",
                 str(tmp_path / "x.sarif")]) == 0
    call = (tmp_path / "log").read_text()
    for f in ("python-security.yaml", "go-security.yaml", "java-servlet-security.yaml"):
        assert f in call
    assert "0 files" in capsys.readouterr().err
    assert main(["scan", "--tool", "semgrep", "--tree", str(tree), "--config", "go",
                 "--out", str(tmp_path / "second" / "x.sarif")]) == 0
    last = (tmp_path / "log").read_text().splitlines()[-1]
    assert "go-security.yaml" in last and "python-security.yaml" not in last


# ---------------------------------------------------------------- m-11
def test_m11_run_follows_atb_data_dir(monkeypatch):
    from appsec_triage_bench import pipeline
    from appsec_triage_bench.dedup import run as t1run

    seen = {}

    def fake(_exp, _results, **kw):
        seen["data_dir"] = kw.get("data_dir")
        raise ValueError("stop")
    monkeypatch.setattr(pipeline, "run", fake)
    monkeypatch.setattr(t1run, "run", fake)
    monkeypatch.setenv("ATB_DATA_DIR", "/tmp/elsewhere")
    assert main(["run", "x.yaml"]) == 2 and seen["data_dir"] == "/tmp/elsewhere"
    seen.clear()
    assert main(["t1", "run", "x.yaml"]) == 2 and seen["data_dir"] == "/tmp/elsewhere"
    assert main(["run", "x.yaml", "--data-dir", "d"]) == 2 and seen["data_dir"] == "d"
