import pytest

from appsec_triage_bench.cwe import CategoryMap
from appsec_triage_bench.gold.benchmark import label_findings, read_expected_results
from appsec_triage_bench.model import Finding, schema_errors


def finding(fid, uri, cwe, kind="fail"):
    return Finding(finding_id=fid, tool="t", tool_version="1", run_index=0, result_index=0,
                   tier="public", rule_id="R", rule_name=None, cwe=cwe, kind=kind,
                   level="warning", level_source="sarif-default", rank=-1.0, uri=uri,
                   uri_base_id=None, start_line=1, end_line=1, start_col=None,
                   snippet_sha256=None, logical_location=None, flow_length=0, message="m")


@pytest.fixture
def cases(tmp_path):
    p = tmp_path / "expected.csv"
    p.write_text("# test name, category, real vulnerability, cwe\n"
                 "Case00001,sqli,true,89\nCase00002,sqli,false,89\nCase00003,xss,true,79\n")
    return read_expected_results(p)


@pytest.fixture
def cwe_map(tmp_path):
    p = tmp_path / "map.yaml"
    p.write_text("categories:\n  sqli: {cwe: 89}\n  xss: {cwe: 79}\n")
    return CategoryMap.load(p)


def test_csv_parsing(cases, tmp_path):
    assert cases["Case00001"].real and not cases["Case00002"].real
    assert cases["Case00003"].cwe == 79
    bad = tmp_path / "bad.csv"
    bad.write_text("Case1,sqli,maybe,89\n")
    with pytest.raises(ValueError):
        read_expected_results(bad)


def test_labels(cases, cwe_map):
    fs = [finding("a", "src/x/Case00001.java", [89]),
          finding("b", "src/x/Case00002.java", [89]),
          finding("c", "src/x/Case00001.java", [79]),
          finding("d", "src/x/Case00001.java", []),
          finding("e", "src/helpers/Util.java", [89]),
          finding("f", "src/x/Case09999.java", [89]),
          finding("g", "src/x/Case00003.java", [79], kind="review"),
          finding("h", "cases/Opaque1.java", [79])]
    labels = label_findings(fs, cases, r"Case\d{5}", cwe_map, alias={"Opaque1": "Case00003"})
    got = {x["finding_id"]: (x["label"], x["reason"]) for x in labels}
    assert got == {"a": ("TP", "cwe-match"), "b": ("FP", "cwe-match"),
                   "c": ("incidental", "cwe-mismatch"), "d": ("incidental", "no-cwe"),
                   "e": ("out-of-scope", "not-a-test-case"),
                   "f": ("out-of-scope", "unknown-test-case"),
                   "g": ("out-of-scope", "kind-not-fail"), "h": ("TP", "cwe-match")}
    for x in labels:
        assert schema_errors(x, "gold.schema.json") == []
