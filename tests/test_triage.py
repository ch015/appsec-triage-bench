"""`atb triage` (v0.3): reading, merging, scoring, baseline, decisions, outputs, gate."""

import gzip
import json
from datetime import date

import pytest

from appsec_triage_bench.cli import main
from appsec_triage_bench.triage.inputs import InputError
from appsec_triage_bench.triage.run import Options, triage
from appsec_triage_bench.triage.sarif_out import github_problems


def res(rule, uri, line, *, msg="m", level="warning", cwe=None, flow=0, props=None,
        base=None, suppressed=False):
    r = {"ruleId": rule, "level": level, "message": {"text": msg},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": uri, **({"uriBaseId": base} if base else {})},
             "region": {"startLine": line}}}]}
    if cwe:
        r["properties"] = {"tags": [f"CWE-{c}" for c in cwe], **(props or {})}
    elif props:
        r["properties"] = props
    if flow:
        r["codeFlows"] = [{"threadFlows": [{"locations": [{}] * flow}]}]
    if suppressed:
        r["suppressions"] = [{"kind": "inSource"}]
    return r


def sarif(path, tool, results, rules=None, **run):
    doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool,
                                                             "rules": rules or []}},
                                         "results": results, **run}]}
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    (r / "app").mkdir(parents=True)
    (r / "tests").mkdir()
    lines = [f"line {i}" for i in range(1, 41)]
    lines[9] = 'cur.execute("select " + x)'          # line 10
    lines[19] = "h = md5(data)  # nosec"              # line 20
    (r / "app" / "db.py").write_text("\n".join(lines) + "\n")
    (r / "tests" / "test_db.py").write_text("assert x\n" * 5)
    return r


def run(tmp_path, files, repo=None, **kw):
    out = tmp_path / kw.pop("out", "out")
    doc, code, _ = triage(Options(sarif=files, out_dir=str(out), repo=str(repo) if repo else
                                  None, today=date(2026, 12, 2), **kw))
    return doc, code, out


def by_rule(doc, rule):
    return [i for i in doc["issues"] if any(m["rule_id"] == rule for m in i["members"])]


def test_merges_same_problem_across_tools_only(tmp_path, repo):
    a = sarif(tmp_path / "a.sarif", "ToolA", [
        res("A-SQL", "app/db.py", 10, cwe=[89], level="error"),
        res("A-SQL2", "app/db.py", 11, cwe=[89]),          # same tool: never merged
        res("A-XSS", "app/db.py", 10, cwe=[79])])           # other weakness: not merged
    b = sarif(tmp_path / "b.sarif", "ToolB", [res("B-SQLI", "app/db.py", 11, cwe=[564])])
    doc, code, _ = run(tmp_path, [a, b], repo)
    assert code == 0 and doc["summary"]["results"] == 4 and doc["summary"]["issues"] == 3
    merged = [i for i in doc["issues"] if len(i["tools"]) == 2]
    assert len(merged) == 1
    rules = {m["rule_id"] for m in merged[0]["members"]}
    assert rules == {"A-SQL2", "B-SQLI"}  # mutual nearest: line 11 pairs with line 11
    assert any(r["signal"] == "corroborated" for r in merged[0]["fp_likelihood"]["reasons"])


def test_one_result_cannot_chain_two_of_another_tool(tmp_path, repo):
    a = sarif(tmp_path / "a.sarif", "ToolA", [res("A", "app/db.py", 10, cwe=[89]),
                                              res("A", "app/db.py", 14, cwe=[89])])
    b = sarif(tmp_path / "b.sarif", "ToolB", [res("B", "app/db.py", 12, cwe=[89])])
    doc, _, _ = run(tmp_path, [a, b], repo, window=3)
    assert doc["summary"]["issues"] == 2
    assert max(len(i["members"]) for i in doc["issues"]) == 2


def test_duplicate_results_collapse(tmp_path, repo):
    r = [res("A", "app/db.py", 10, cwe=[89])]
    doc, _, _ = run(tmp_path, [sarif(tmp_path / "a.sarif", "T", r),
                               sarif(tmp_path / "b.sarif", "T", r)], repo)
    assert doc["summary"]["results"] == 2 and doc["summary"]["issues"] == 1


def test_fp_likelihood_and_priority_explain_themselves(tmp_path, repo):
    s = sarif(tmp_path / "a.sarif", "T", [
        res("SQL", "app/db.py", 10, cwe=[89], level="error", flow=3),
        res("HASH", "app/db.py", 20, cwe=[328], level="error"),
        res("ASSERT", "tests/test_db.py", 1, cwe=[703], level="error")])
    doc, _, _ = run(tmp_path, [s], repo)
    sql, hsh, ass = (by_rule(doc, r)[0] for r in ("SQL", "HASH", "ASSERT"))
    sig = {i["rule"]["id"]: {r["signal"] for r in i["fp_likelihood"]["reasons"]}
           for i in (sql, hsh, ass)}
    assert "dataflow" in sig["SQL"] and "inline-suppression" in sig["HASH"]
    assert "test-code" in sig["ASSERT"]
    assert sql["fp_likelihood"]["score"] < ass["fp_likelihood"]["score"]
    assert ass["fp_likelihood"]["score"] < hsh["fp_likelihood"]["score"]
    assert sql["priority"]["score"] > ass["priority"]["score"]
    assert doc["issues"][0]["rule"]["id"] == "SQL"  # sorted by priority


def test_sca_severity_kev_and_fix(tmp_path, repo):
    rules = [{"id": "CVE-2024-0001", "properties": {"security-severity": "7.5",
                                                     "tags": ["vulnerability", "HIGH"]}}]
    msg = ("Package: libx\nInstalled Version: 1.0\nVulnerability CVE-2024-0001\n"
           "Severity: HIGH\nFixed Version: 1.2")
    s = sarif(tmp_path / "t.sarif", "Trivy", [res("CVE-2024-0001", "requirements.txt", 1,
                                                  msg=msg)], rules)
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-0001"}]}))
    doc, _, _ = run(tmp_path, [s], repo, kev=str(kev))
    i = doc["issues"][0]
    assert i["kind"] == "sca" and i["package"] == {"name": "libx", "installed": "1.0",
                                                   "fixed": "1.2", "vuln_id": "CVE-2024-0001"}
    sig = {r["signal"]: r["effect"] for r in i["priority"]["reasons"]}
    assert sig["severity"] == 75 and sig["kev"] == 15 and sig["fix-available"] == 3


def test_baseline_states_follow_moved_changed_and_fixed_lines(tmp_path, repo):
    base = sarif(tmp_path / "base.sarif", "T", [
        res("SQL", "app/db.py", 10, cwe=[89]),
        res("HASH", "app/db.py", 20, cwe=[328]),
        res("GONE", "app/db.py", 30, cwe=[22])])
    d1, _, out1 = run(tmp_path, [base], repo, out="base")
    # new commit: 5 lines inserted at the top, line 25 (old 20) edited, GONE fixed, one new
    db = repo / "app" / "db.py"
    lines = db.read_text().splitlines()
    lines[19] = "h = md5(data, usedforsecurity=True)  # nosec"
    db.write_text("\n".join([f"new {k}" for k in range(5)] + lines) + "\n")
    head = sarif(tmp_path / "head.sarif", "T", [
        res("SQL", "app/db.py", 15, cwe=[89]),
        res("HASH", "app/db.py", 25, cwe=[328]),
        res("NEW", "app/db.py", 3, cwe=[78], level="error")])
    d2, code, _ = run(tmp_path, [head], repo, out="head", baseline=str(out1),
                      fail_on="low")
    st = {i["rule"]["id"]: i["baseline_state"] for i in d2["issues"]}
    assert st == {"SQL": "unchanged", "HASH": "updated", "NEW": "new"}
    assert [a["rule"]["id"] for a in d2["absent"]] == ["GONE"]
    assert d2["summary"]["baseline"] == {"new": 1, "unchanged": 1, "updated": 1, "absent": 1}
    assert "moved from app/db.py:10" in by_rule(d2, "SQL")[0]["state_note"]
    # gate scope defaults to "new" with a baseline: new issues plus issues matched only
    # by proximity (the HASH line was edited), not the unchanged SQL issue (V-01)
    assert d2["gate"]["scope"] == "new" and sorted(d2["gate"]["breaching"]) == sorted(
        [by_rule(d2, "NEW")[0]["issue_id"], by_rule(d2, "HASH")[0]["issue_id"]]) and code == 1


def test_decisions_skip_the_gate_and_expire(tmp_path, repo):
    s = sarif(tmp_path / "a.sarif", "T", [res("SQL", "app/db.py", 10, cwe=[89],
                                                level="error", flow=3)])
    d1, code, _ = run(tmp_path, [s], repo, fail_on="medium")
    assert code == 1
    fp = d1["issues"][0]["fingerprint"]
    dec = tmp_path / "decisions.yaml"
    dec.write_text(f"- fingerprint: {fp}\n  status: false-positive\n  reason: x is an int\n")
    d2, code, out = run(tmp_path, [s], repo, fail_on="medium", decisions=str(dec))
    assert code == 0 and d2["issues"][0]["decision"]["status"] == "false-positive"
    sar = json.loads((out / "triaged.sarif").read_text())
    assert sar["runs"][0]["results"][0]["suppressions"][0]["status"] == "accepted"
    dec.write_text(f"- fingerprint: {fp}\n  status: accepted-risk\n  reason: r\n"
                   "  expires: 2026-01-01\n")
    d3, code, _ = run(tmp_path, [s], repo, fail_on="medium", decisions=str(dec))
    assert code == 1 and any("expired" in w for w in d3["warnings"])
    dec.write_text("- fingerprint: nope\n  status: false-positive\n  reason: r\n")
    with pytest.raises(InputError, match="fingerprint"):
        run(tmp_path, [s], repo, decisions=str(dec))


def test_outputs_sarif_for_github_and_escaped_reports(tmp_path, repo):
    evil = '<script>alert(1)</script> | `x` **y**'
    s = sarif(tmp_path / "a.sarif", "T", [res("R|<b>", "app/db.py", 10, cwe=[89], msg=evil)])
    doc, _, out = run(tmp_path, [s], repo)
    sar = json.loads((out / "triaged.sarif").read_text())
    assert github_problems(sar) == [] and doc["sarif_output"]["github_checks"] == []
    r = sar["runs"][0]["results"][0]
    assert r["baselineState"] == "new" and 0 <= r["rank"] <= 100
    assert r["partialFingerprints"]["atbFingerprint/v1"] == doc["issues"][0]["fingerprint"]
    rule = sar["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["id"] == "t/R|<b>" and 0 <= float(rule["properties"]["security-severity"]) <= 10
    html = (out / "report.html").read_text()
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "Content-Security-Policy" in html and "<script" not in html.lower()
    md = (out / "report.md").read_text()
    assert "R\\|\\<b\\>" in md and "<script>" not in md


def test_github_checks_catch_bad_sarif():
    bad = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x", "rules": [
        {"id": "r", "properties": {"security-severity": "11"}}]}}, "results": [
        {"ruleId": "zz", "message": {"text": ""}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "/abs/x.py"}, "region": {}}}]}]}]}
    probs = " ".join(github_problems(bad))
    for p in ("security-severity", "empty message", "not in rules", "repository-relative",
              "startLine"):
        assert p in probs


def test_paths_from_tools_resolve_inside_the_repo(tmp_path, repo):
    (repo / "src" / "main" / "java" / "org" / "x").mkdir(parents=True)
    (repo / "src" / "main" / "java" / "org" / "x" / "A.java").write_text("a\nb\n")
    s = sarif(tmp_path / "a.sarif", "T", [
        res("R1", "org/x/A.java", 1, base="B"),                     # SpotBugs style
        res("R2", "file:///src/app/db.py", 10),                      # container path
        res("R3", "../../etc/passwd", 1),                            # outside the repo
        res("R4", f"file://{repo.resolve()}/app/db.py", 20)],        # absolute in repo
        originalUriBaseIds={"B": {"uri": "file:/build/src/main/java/"}})
    doc, _, out = run(tmp_path, [s], repo, strip_prefix=["/src"])
    loc = {i["rule"]["id"]: i["location"] for i in doc["issues"]}
    assert loc["R1"]["uri"] == "src/main/java/org/x/A.java"
    assert loc["R1"]["path_status"] == "suffix"
    assert loc["R2"] == {"uri": "app/db.py", "start_line": 10, "end_line": 10,
                         "path_status": "ok"}
    assert loc["R3"]["path_status"] == "outside"
    assert loc["R4"]["uri"] == "app/db.py"
    sar = json.loads((out / "triaged.sarif").read_text())
    assert {r["ruleId"] for r in sar["runs"][0]["results"]} == {"t/R1", "t/R2", "t/R4"}
    assert github_problems(sar) == []


def test_bad_inputs_are_clear_errors(tmp_path, repo):
    (tmp_path / "x.sarif").write_text("{not json")
    with pytest.raises(InputError, match="not JSON"):
        run(tmp_path, [str(tmp_path / "x.sarif")])
    (tmp_path / "v.sarif").write_text(json.dumps({"version": "2.0.0", "runs": []}))
    with pytest.raises(InputError, match="version"):
        run(tmp_path, [str(tmp_path / "v.sarif")])
    with pytest.raises(InputError, match="no such file"):
        run(tmp_path, [str(tmp_path / "missing.sarif")])
    (tmp_path / "b.json").write_text("{}")
    s = sarif(tmp_path / "ok.sarif", "T", [])
    with pytest.raises(InputError, match="not an atb triage.json"):
        run(tmp_path, [s], baseline=str(tmp_path / "b.json"))
    with pytest.raises(InputError, match="fail-on"):
        run(tmp_path, [s], fail_on="severe")


def test_gzip_input_and_byte_identical_reruns(tmp_path, repo):
    raw = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "T"}},
                      "results": [res("R", "app/db.py", 10, cwe=[89])]}]}).encode()
    gz = tmp_path / "a.sarif.gz"
    gz.write_bytes(gzip.compress(raw))
    run(tmp_path, [str(gz)], repo, out="o1")
    run(tmp_path, [str(gz)], repo, out="o2")
    for f in ("triage.json", "report.md", "report.html", "triaged.sarif"):
        assert (tmp_path / "o1" / f).read_bytes() == (tmp_path / "o2" / f).read_bytes()


def test_cli_exit_codes(tmp_path, repo, capsys):
    s = sarif(tmp_path / "a.sarif", "T", [res("R", "app/db.py", 10, cwe=[89],
                                              level="error", flow=2)])
    base = ["triage", "--sarif", s, "--repo", str(repo), "--out-dir", str(tmp_path / "o")]
    assert main(base) == 0
    assert main(base + ["--fail-on", "medium"]) == 1
    assert "breaching" in capsys.readouterr().out
    assert main(["triage", "--sarif", str(tmp_path / "nope.sarif")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_only_counterpart_in_file_is_updated_even_far_away(tmp_path, repo):
    base = sarif(tmp_path / "b.sarif", "T", [res("X", "app/db.py", 5, cwe=[611])])
    _, _, out1 = run(tmp_path, [base], repo, out="base")
    db = repo / "app" / "db.py"
    lines = db.read_text().splitlines()
    lines[29] = "rewritten parser call"
    db.write_text("\n".join(lines) + "\n")
    head = sarif(tmp_path / "h.sarif", "T", [res("X", "app/db.py", 30, cwe=[611])])
    d2, _, _ = run(tmp_path, [head], repo, out="head", baseline=str(out1))
    assert d2["issues"][0]["baseline_state"] == "updated" and d2["absent"] == []
    assert "moved from line 5" in d2["issues"][0]["state_note"]


def test_known_tool_cwe_choice_does_not_block_a_merge(tmp_path, repo):
    # Bandit tags eval (B307) as CWE-78; another tool calls the same line CWE-94.
    bandit = sarif(tmp_path / "b.sarif", "Bandit", [res("B307", "app/db.py", 10, cwe=[78])])
    other = sarif(tmp_path / "o.sarif", "Other", [res("eval", "app/db.py", 10, cwe=[94])])
    doc, _, _ = run(tmp_path, [bandit, other], repo)
    assert doc["summary"]["issues"] == 1
    m = {x["tool"]: x for x in doc["issues"][0]["members"]}
    assert m["Bandit"]["cwe"] == [94] and m["Bandit"]["tool_cwe"] == [78]


def test_rule_history_from_own_decisions_moves_fp_likelihood(tmp_path, repo):
    rs = [res("NOISY", "app/db.py", n, cwe=[330]) for n in (1, 2, 3, 4)] + [
        res("REAL", "app/db.py", n, cwe=[89]) for n in (11, 12, 13, 14)]
    s = sarif(tmp_path / "a.sarif", "T", rs)
    d1, _, _ = run(tmp_path, [s], repo, out="o1")
    fps = {(i["rule"]["id"], i["location"]["start_line"]): i["fingerprint"]
           for i in d1["issues"]}
    dec = tmp_path / "d.yaml"
    dec.write_text("".join(
        f"- fingerprint: {fps[(r, n)]}\n  status: {st}\n  reason: r\n"
        for r, st in (("NOISY", "false-positive"), ("REAL", "accepted-risk"))
        for n in ((1, 2, 3) if r == "NOISY" else (11, 12, 13))))
    d2, _, _ = run(tmp_path, [s], repo, out="o2", decisions=str(dec))
    left = {i["rule"]["id"]: i for i in d2["issues"] if not i["decision"]}
    before = {i["rule"]["id"]: i["fp_likelihood"]["score"] for i in d1["issues"]}
    assert left["NOISY"]["fp_likelihood"]["score"] > before["NOISY"]
    assert left["REAL"]["fp_likelihood"]["score"] < before["REAL"]
    why = [r for r in left["NOISY"]["fp_likelihood"]["reasons"] if r["signal"] == "rule-history"]
    assert why and "3 of 3" in why[0]["text"]
    assert d2["summary"]["rules_with_decision_history"] == 2


def test_triage_json_matches_its_schema(tmp_path, repo):
    from appsec_triage_bench.model import schema_errors

    s = sarif(tmp_path / "a.sarif", "T", [res("R", "app/db.py", 10, cwe=[89])])
    _, _, out = run(tmp_path, [s], repo)
    doc = json.loads((out / "triage.json").read_text())
    assert schema_errors(doc, "triage.schema.json") == []
    doc["issues"][0]["priority"]["score"] = 101
    assert schema_errors(doc, "triage.schema.json")
