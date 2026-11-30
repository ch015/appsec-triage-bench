import json

import pytest

from appsec_triage_bench.model import schema_errors
from appsec_triage_bench.normalize.sarif import (
    SarifError,
    effective_level,
    effective_rank,
    extract_cwes,
    normalize_file,
    normalize_log,
    schema_validation_errors,
    structural_errors,
)


def run_with(rules=None, invocations=None, taxonomies=None, results=None, artifacts=None):
    run = {"tool": {"driver": {"name": "t", "version": "1", "rules": rules or []}},
           "results": results or []}
    if invocations is not None:
        run["invocations"] = invocations
    if taxonomies is not None:
        run["taxonomies"] = taxonomies
    if artifacts is not None:
        run["artifacts"] = artifacts
    return run


RULES = [{"id": "R0", "defaultConfiguration": {"level": "error", "rank": 80.0}},
         {"id": "R1"}]


@pytest.mark.parametrize("result,expected", [
    ({"ruleId": "R0", "level": "note"}, ("note", "result")),
    ({"ruleId": "R0", "kind": "pass"}, ("none", "kind-not-fail")),
    ({"ruleId": "R0", "kind": "informational", "level": "warning"}, ("none", "kind-not-fail")),
    ({"ruleId": "R0"}, ("error", "rule-default")),
    ({"ruleIndex": 0}, ("error", "rule-default")),
    ({"ruleId": "R1"}, ("warning", "sarif-default")),
    ({"ruleId": "R0/sub"}, ("error", "rule-default")),   # hierarchical ruleId (§3.27.5)
    ({"ruleId": "UNKNOWN"}, ("warning", "sarif-default")),
])
def test_level_procedure(result, expected):
    assert effective_level(result, run_with(RULES)) == expected


def test_level_override_needs_invocation_index():
    inv = [{"executionSuccessful": True, "ruleConfigurationOverrides": [
        {"descriptor": {"index": 0}, "configuration": {"level": "note", "rank": 5.0}}]}]
    run = run_with(RULES, invocations=inv)
    with_inv = {"ruleId": "R0", "provenance": {"invocationIndex": 0}}
    assert effective_level(with_inv, run) == ("note", "override")
    assert effective_rank(with_inv, run) == 5.0
    # No invocationIndex → override does not apply → rule default.
    assert effective_level({"ruleId": "R0"}, run) == ("error", "rule-default")


def test_rank_procedure():
    run = run_with(RULES)
    assert effective_rank({"ruleId": "R0", "rank": 12}, run) == 12.0
    assert effective_rank({"ruleId": "R0"}, run) == 80.0
    assert effective_rank({"ruleId": "R1"}, run) == -1.0
    assert effective_rank({"ruleId": "R0", "kind": "review"}, run) is None


def test_cwe_extraction_from_all_supported_places():
    cwe_ref = {"name": "CWE"}
    rules = [{"id": "A",
              "relationships": [{"target": {"id": "89", "toolComponent": cwe_ref}}],
              "properties": {"tags": ["security", "external/cwe/cwe-079", "CWE-22"],
                             "cwe": "CWE-90"}},
             {"id": "B", "relationships": [{"target": {"id": "OTHER-1",
                                                       "toolComponent": {"name": "OWASP"}}}]},
             {"id": "C",
              "relationships": [{"target": {"id": "643", "toolComponent": {"index": 0}}}]}]
    run = run_with(rules, taxonomies=[{"name": "CWE"}])
    assert extract_cwes({"ruleId": "A"}, run) == [22, 79, 89, 90]
    assert extract_cwes({"ruleId": "B"}, run) == []
    assert extract_cwes({"ruleId": "C"}, run) == [643]
    taxa = {"ruleId": "B", "taxa": [{"id": "327", "toolComponent": {"name": "cwe"}}]}
    assert extract_cwes(taxa, run) == [327]
    # "cwe" inside a longer word is not a CWE tag
    run2 = run_with([{"id": "D", "properties": {"tags": ["newcwe1x", "cwe-0"]}}])
    assert extract_cwes({"ruleId": "D"}, run2) == []


def test_normalize_log_fields_ids_and_loss():
    doc = {"version": "2.1.0", "runs": [run_with(
        [{"id": "R0", "name": "RuleZero", "defaultConfiguration": {"level": "error"}}],
        artifacts=[{"location": {"uri": "src/A.java", "uriBaseId": "SRC"}}],
        results=[
            {"ruleId": "R0", "message": {"text": "m"}, "suppressions": [],
             "locations": [{"physicalLocation": {"artifactLocation": {"index": 0},
                                                 "region": {"startLine": 3, "startColumn": 2,
                                                            "snippet": {"text": "x()"}}},
                            "logicalLocations": [{"fullyQualifiedName": "A.m"}]}],
             "codeFlows": [{"threadFlows": [{"locations": [{}, {}, {}]}]}],
             "partialFingerprints": {"primaryLocationLineHash": "abc:1"}},
            {"ruleId": "R0", "message": {"id": "default"}},
        ])]}
    findings, stats = normalize_log(doc)
    f = findings[0].to_dict()
    assert schema_errors(f, "finding.schema.json") == []
    assert (f["uri"], f["uri_base_id"], f["start_line"], f["end_line"], f["start_col"]) == \
        ("src/A.java", "SRC", 3, 3, 2)
    assert f["logical_location"] == "A.m" and f["flow_length"] == 3
    assert f["rule_name"] == "RuleZero" and f["level"] == "error"
    assert f["snippet_sha256"] and len(f["snippet_sha256"]) == 64
    assert f["partial_fingerprints"] == {"primaryLocationLineHash": "abc:1"}
    assert findings[1].message == "default" and findings[1].uri is None
    assert stats["conversion_loss"] == {"suppressions": 1}
    assert findings[0].finding_id != findings[1].finding_id
    again, _ = normalize_log(doc)
    assert [x.finding_id for x in again] == [x.finding_id for x in findings]


def test_structural_errors():
    assert structural_errors([]) == ["log is not a JSON object"]
    errs = structural_errors({"version": "2.0.0", "runs": [{"tool": {"driver": {}},
                                                            "results": [{"message": {}}]}]})
    assert any("version" in e for e in errs)
    assert any("driver.name" in e for e in errs)
    assert any("message needs text or id" in e for e in errs)
    with pytest.raises(SarifError):
        normalize_log({"version": "2.1.0", "runs": "x"})


def test_optional_schema_validation(tmp_path):
    # A tiny draft-04 schema standing in for the official one (which is fetched, not committed).
    schema = {"$schema": "http://json-schema.org/draft-04/schema#", "type": "object",
              "required": ["version", "runs"],
              "properties": {"version": {"enum": ["2.1.0"]}, "runs": {"type": "array"}}}
    sp = tmp_path / "schema.json"
    sp.write_text(json.dumps(schema))
    assert schema_validation_errors({"version": "2.1.0", "runs": []}, sp) == []
    assert schema_validation_errors({"version": "2.1.0"}, sp)
    log = tmp_path / "log.sarif"
    log.write_text(json.dumps({"version": "2.1.0", "runs": []}))
    _, stats = normalize_file(log, schema_path=sp)
    assert stats["schema_validation"] == {"performed": True, "errors": []}
    _, stats = normalize_file(log, schema_path=tmp_path / "absent.json")
    assert stats["schema_validation"]["performed"] is False


def test_placeholder_fingerprints_are_dropped():
    doc = {"version": "2.1.0", "runs": [run_with(results=[
        {"ruleId": "R", "message": {"text": "m"},
         "fingerprints": {"matchBasedId/v1": "requires login", "real/v1": "abc"}}])]}
    findings, stats = normalize_log(doc)
    assert findings[0].fingerprints == {"real/v1": "abc"}
    assert stats["placeholder_fingerprints_dropped"] == {"matchBasedId/v1": 1}
