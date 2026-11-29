"""Regression tests for the v0.1 implementation review (IDs I-01 … I-19).

Each test reproduces one review finding. They were written before the fixes and
failed on commit f0d4027; see IMPL-REVIEW-RESPONSE.md (kept outside the repo).
"""

from __future__ import annotations

import json
import socket
from collections import Counter
from pathlib import Path

import pytest
import yaml

from appsec_triage_bench.cli import main
from appsec_triage_bench.export import public_profile as pp
from appsec_triage_bench.export.public_profile import load_profile, to_public
from appsec_triage_bench.pipeline import run
from appsec_triage_bench.sanitize.java import SanitizeSpec, opaque_id, sanitize_cases
from appsec_triage_bench.scoring import fp, stats
from appsec_triage_bench.split.groups import GroupSpec, split_cases
from appsec_triage_bench.util import canonical_json, sha256_file

EXP = "experiments/sample-fp-rule.yaml"
GOLDEN = Path(__file__).parent / "golden" / "sample-core-metrics.json"


def write_exp(tmp_path: Path, **changes) -> str:
    exp = yaml.safe_load(Path(EXP).read_text())
    exp.update(changes)
    p = tmp_path / "exp.yaml"
    p.write_text(yaml.safe_dump(exp))
    return str(p)


def sample_spec(prefix="SampleCase"):
    return SanitizeSpec.load("specs/sanitize/benchmark-java.yaml",
                             test_name_pattern=prefix + r"\d{5}", test_name_prefix=prefix,
                             categories=["sqli", "xss", "weakrand"], salt="test-salt")


# ---------------------------------------------------------------- I-01 leakage floor
def test_I01_null_tool_control_and_nn_transfer_are_reported(repo_root, tmp_path):
    r = run(EXP, str(tmp_path / "res"), data_dir=str(tmp_path / "data"))
    leak = r["leakage"]
    # A tool with no signal: one rule per CWE, constant level. Level cut cannot help.
    assert leak["null_tool"]["fp-tool-level"]["J"] == 0
    assert set(leak["null_tool"]) == set(r["methods"])
    assert "J" in leak["nn_label_transfer"]
    assert "leakage floor" in (tmp_path / "res" / r["run_id"] / "report.md").read_text().lower()


# ---------------------------------------------------------------- I-02 base-rate stratification
def test_I02_split_preserves_tp_rate_when_sink_decides_label():
    gspec = GroupSpec.from_dict({
        "group_by": ["category", "source", "sink"],
        "sources": {f"s{i}": f"src{i}\\(" for i in range(6)},
        "sinks": {"w": {"secure": r"Secure\(", "weak": r"Weak\("}}})
    srcs, cats, labels = {}, {}, {}
    n = 0
    for i in range(6):
        for sink, real in (("Secure", False), ("Weak", True)):
            for k in range(3):
                n += 1
                name = f"C{n:03d}"
                srcs[name] = f"x = src{i}(); {sink}(x); int pad{k} = {k};"
                cats[name], labels[name] = "w", real
    res = split_cases(srcs, cats, gspec, seed=5, labels=labels)
    rates = res["summary"]["tp_rate_by_category"]["w"]
    assert abs(rates["dev"] - rates["test"]) <= 0.2
    assert res["summary"]["max_tp_rate_gap"] <= 0.2


# ---------------------------------------------------------------- I-03 protocol strings untouched
def test_I03_header_names_are_not_rewritten(repo_root, tmp_path):
    src = tmp_path / "SampleCase00001.java"
    src.write_text('class SampleCase00001 {\n'
                   '  void m() { response.setHeader("X-XSS-Protection", "0");\n'
                   '    log("Problem executing xss - TestCase"); }\n}\n')
    res = sanitize_cases({"SampleCase00001": src}, tmp_path / "out", sample_spec())
    out = (tmp_path / "out" / res.files["SampleCase00001"]).read_text()
    assert '"X-XSS-Protection"' in out
    assert '"Problem executing op - run"' in out
    changed = res.changed_strings
    assert changed == {'"Problem executing xss - TestCase"': 1}


# ---------------------------------------------------------------- I-04 public profile leaks
LEAK = {"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "t", "rules": [{"id": "R"}]}},
    "originalUriBaseIds": {"SRC": {"uri": "file:///home/alice/secret-project/"}},
    "properties": {"host": "user alice on host build-01"},
    "artifacts": [{"location": {"uri": "file:///home/alice/secret-project/src/Foo.java"}}],
    "invocations": [{"executionSuccessful": True,
                     "toolExecutionNotifications": [{"message": {"text": "String q = x;"}}],
                     "toolConfigurationNotifications": [{"message": {"text": "/home/alice"}}]}],
    "graphs": [{"description": {"text": "g"}}],
    "results": [{
        "ruleId": "R", "message": {"text": "m"},
        "properties": {"snippet": "String q = request.getParameter(x);"},
        "webRequest": {"target": "http://intranet/"},
        "locations": [{"physicalLocation": {"artifactLocation": {
            "uri": "file:///home/alice/secret-project/src/Foo.java"}, "region": {"startLine": 3}}}],
        "codeFlows": [{"threadFlows": [{"locations": [{
            "state": {"q": {"text": "request.getParameter(x)"}},
            "location": {"physicalLocation": {"artifactLocation": {"uri": "src/Foo.java"}}}}]}]}],
    }],
}]}


def test_I04_public_profile_relativises_and_strips(repo_root):
    pub = to_public(LEAK, load_profile("specs/sarif/public-profile.yaml"))
    text = json.dumps(pub)
    for needle in ("/home/alice", "alice", "getParameter", "intranet", "String q"):
        assert needle not in text, needle
    run_ = pub["runs"][0]
    assert run_["artifacts"][0]["location"]["uri"] == "src/Foo.java"
    loc = run_["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert loc["uri"] == "src/Foo.java"


def test_I04_unresolvable_absolute_uri_fails(repo_root):
    doc = json.loads(json.dumps(LEAK))
    doc["runs"][0].pop("originalUriBaseIds")
    with pytest.raises(pp.PublicProfileError, match="absolute"):
        to_public(doc, load_profile("specs/sarif/public-profile.yaml"))


def test_I04_residue_check_covers_helpers(repo_root, tmp_path):
    r = run(EXP, str(tmp_path), data_dir=str(tmp_path / "data"))
    info = r["public_export"]["examples/sample/scan/fixture-sast.sarif"]
    assert info["residue"]["source_files"] == 289  # 288 cases + 1 helper


# ---------------------------------------------------------------- I-05 dev-only phase
def test_I05_default_phase_is_dev_and_hides_test(repo_root, tmp_path):
    r = run(EXP, str(tmp_path), data_dir=str(tmp_path / "data"))
    assert r["phase"] == "dev"
    assert r["scoring"]["test_findings"] is None
    for m in r["methods"].values():
        assert m["eval"] == "dev-cv"
    assert not (tmp_path / r["run_id"] / "decisions" / "fp-feat-lr.test.jsonl").exists()


def test_I05_test_phase_requires_matching_prereg(repo_root, tmp_path):
    with pytest.raises(PermissionError, match="prereg"):
        run("experiments/v0.1-fp-rule.yaml", str(tmp_path), phase="test",
            data_dir=str(tmp_path / "data"))
    bad = write_exp(tmp_path, prereg={"path": "examples/sample/PREREG-SAMPLE.md",
                                       "sha256": "0" * 64})
    with pytest.raises(PermissionError, match="sha256"):
        run(bad, str(tmp_path / "r"), phase="test", data_dir=str(tmp_path / "data"))
    r = run(EXP, str(tmp_path / "ok"), phase="test", data_dir=str(tmp_path / "data"))
    assert r["phase"] == "test" and r["prereg"]["sha256"] == sha256_file(
        "examples/sample/PREREG-SAMPLE.md")


# ---------------------------------------------------------------- I-06 opaque IDs not reversible
def test_I06_salt_is_secret_and_results_do_not_depend_on_it(repo_root, tmp_path):
    assert "salt" not in Path("specs/sanitize/benchmark-java.yaml").read_text()
    a = run(EXP, str(tmp_path / "a"), data_dir=str(tmp_path / "da"))
    b = run(EXP, str(tmp_path / "b"), data_dir=str(tmp_path / "db"))
    salt_a = (tmp_path / "da" / "secrets" / "sanitize-salt").read_text()
    salt_b = (tmp_path / "db" / "secrets" / "sanitize-salt").read_text()
    assert salt_a != salt_b and len(salt_a.strip()) == 64
    assert a["run_id"] == b["run_id"]
    ra = (tmp_path / "a" / a["run_id"] / "results.json").read_bytes()
    rb = (tmp_path / "b" / b["run_id"] / "results.json").read_bytes()
    assert ra == rb
    manifest = (tmp_path / "a" / a["run_id"] / "manifest.json").read_text()
    assert salt_a.strip() not in manifest and "salt_sha256" in manifest
    assert opaque_id("SampleCase00001", "Case", salt_a) != opaque_id(
        "SampleCase00001", "Case", salt_b)


# ---------------------------------------------------------- I-07 / I-08 CLI isolation
def test_I07_cli_data_dir_isolates_from_fetched_data(repo_root, tmp_path, capsys):
    code = main(["run", "experiments/v0.1-fp-rule.yaml", "--data-dir", str(tmp_path / "d"),
                 "--results-dir", str(tmp_path / "r")])
    assert code == 2 and "atb fetch" in capsys.readouterr().err


def test_I08_missing_sarif_points_to_readme(repo_root, tmp_path, capsys):
    exp = write_exp(tmp_path, sarif=[{"path": "scans/none/missing.sarif", "tier": "public"}])
    code = main(["run", exp, "--data-dir", str(tmp_path / "d"), "--results-dir", str(tmp_path)])
    err = capsys.readouterr().err
    assert code == 2 and "README" in err and "does not build or scan" in err


# ---------------------------------------------------------------- I-09 bare prefix literal
def test_I09_bare_test_name_prefix_is_a_strict_clue_and_rewritten(repo_root, tmp_path):
    src = tmp_path / "SampleCase00001.java"
    src.write_text('class SampleCase00001 { int n = name.substring("SampleCase".length()); }\n')
    spec = sample_spec()
    res = sanitize_cases({"SampleCase00001": src}, tmp_path / "out", spec)
    out = (tmp_path / "out" / res.files["SampleCase00001"]).read_text()
    assert '"SampleCase"' not in out and '"Case".length()' in out
    assert res.clues["strict_total"] == 0
    assert any(r["name"] == "test-name-prefix" for r in spec.strict)


# ---------------------------------------------------------------- I-10 columns of opaque IDs
def test_I10_opaque_id_keeps_name_length():
    for name in ("SampleCase00001", "BenchmarkTest02740"):
        oid = opaque_id(name, "Case", "s")
        assert len(oid) == len(name) and oid.startswith("Case") and oid[4:].isdigit()


# ---------------------------------------------------------------- I-11 absolute paths
def test_I11_absolute_experiment_path_gives_same_run_and_no_abs_paths(repo_root, tmp_path):
    rel = run(EXP, str(tmp_path / "rel"), data_dir=str(tmp_path / "d"))
    ab = run(str(repo_root / EXP), str(tmp_path / "abs"), data_dir=str(tmp_path / "d"))
    assert rel["run_id"] == ab["run_id"]
    out = tmp_path / "abs" / ab["run_id"]
    assert (out / "results.json").read_bytes() == (
        tmp_path / "rel" / rel["run_id"] / "results.json").read_bytes()
    for name in ("results.json", "report.md", "manifest.json"):
        assert str(repo_root) not in (out / name).read_text(), name
        assert str(tmp_path) not in (out / name).read_text(), name


# ---------------------------------------------------------------- I-12 manifest completeness
def test_I12_manifest_pins_lock_cwe_xml_and_all_distributions(repo_root, tmp_path):
    xml = tmp_path / "cwec.xml"
    xml.write_text('<?xml version="1.0"?><Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" '
                   'Version="0"><Weaknesses/></Weakness_Catalog>')
    exp = write_exp(tmp_path, cwe_xml=str(xml))
    r = run(exp, str(tmp_path / "r"), data_dir=str(tmp_path / "d"))
    m = json.loads((tmp_path / "r" / r["run_id"] / "manifest.json").read_text())
    names = set(m["inputs_sha256"])
    assert any(k.endswith("cwec.xml") for k in names)
    assert m["uv_lock_sha256"] == sha256_file("uv.lock")
    assert len(m["dependencies"]) >= 10 and m["dependencies"]["pyyaml"] == "6.0.4"


# ---------------------------------------------------------------- I-13 golden values
def test_I13_sample_matches_golden_metrics(repo_root, tmp_path):
    r = run(EXP, str(tmp_path), phase="test", data_dir=str(tmp_path / "d"))
    core = {mid: {k: m["metrics"][k] for k in ("FPRR", "TPLR", "J", "MCC")}
            for mid, m in r["methods"].items()}
    core["_leakage_null_tool_J"] = {k: v["J"] for k, v in r["leakage"]["null_tool"].items()}
    golden = json.loads(GOLDEN.read_text())
    # Same rounding as every artefact (6 digits); a change here means the sample numbers moved.
    assert json.loads(canonical_json(core)) == golden


# ---------------------------------------------------------------- I-14 network guard
def test_I14_guard_blocks_dns_udp_and_connect_ex():
    with pytest.raises(RuntimeError):
        socket.getaddrinfo("localhost", 80)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(RuntimeError):
            s.sendto(b"x", ("127.0.0.1", 9))
        with pytest.raises(RuntimeError):
            s.connect_ex(("127.0.0.1", 9))
    finally:
        s.close()


# ---------------------------------------------------------------- I-15 permutation denominator
def test_I15_undefined_permutations_leave_the_denominator():
    a = [fp.counts([("TP", "keep"), ("FP", "suppress")]) for _ in range(10)]
    b = [fp.counts([("TP", "keep"), ("FP", "keep")]) for _ in range(10)]
    calls = Counter()

    def flaky(c):
        calls["n"] += 1
        return None if calls["n"] % 3 == 0 else fp.metrics(c)["J"]

    r = stats.paired_permutation(a, b, flaky, iterations=300, seed=1)
    assert r["undefined_resamples"] > 0
    valid = r["iterations"] - r["undefined_resamples"]
    assert r["p_value"] == pytest.approx((r["extreme"] + 1) / (valid + 1))


# ---------------------------------------------------------------- I-16 GPL sources not in results
def test_I16_results_dir_holds_no_sources_and_lists_publishable(repo_root, tmp_path):
    r = run(EXP, str(tmp_path / "r"), data_dir=str(tmp_path / "d"))
    out = tmp_path / "r" / r["run_id"]
    assert not (out / "sanitized").exists()
    assert not list(out.rglob("*.java"))
    pub = json.loads((out / "publishable.json").read_text())
    assert "gold.jsonl" in pub["local_only"] and "results.json" in pub["publishable"]
    assert set(pub["publishable"]) | set(pub["local_only"]) >= {
        p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()} - {
        "publishable.json"}


# ---------------------------------------------------------------- I-19 view has no CSV category
def test_I19_code_view_signature_comes_from_finding_cwe(repo_root, tmp_path):
    r = run(EXP, str(tmp_path), data_dir=str(tmp_path / "d"))
    view = json.loads((tmp_path / r["run_id"] / "views.sample.json").read_text())
    assert view and all("category" not in v for v in view.values())
