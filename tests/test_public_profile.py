from appsec_triage_bench.export.public_profile import load_profile, residue, to_public

SOURCE = 'String q = "SELECT * FROM t WHERE id = " + request.getParameter("id");\n'

DOC = {"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "t", "rules": [{"id": "R", "fullDescription": {"text": "SQLi"}}]}},
    "invocations": [{"executionSuccessful": True, "commandLine": "t /home/me/x",
                     "workingDirectory": {"uri": "file:///home/me/"}}],
    "originalUriBaseIds": {"SRC": {"uri": "file:///home/me/src/"}},
    "artifacts": [{"location": {"uri": "A.java"}, "contents": {"text": SOURCE}}],
    "results": [{
        "ruleId": "R", "message": {"text": f"Tainted: {SOURCE}"},
        "locations": [{"message": {"text": SOURCE}, "physicalLocation": {
            "artifactLocation": {"uri": "A.java"},
            "region": {"startLine": 1, "snippet": {"text": SOURCE}},
            "contextRegion": {"startLine": 1, "snippet": {"text": SOURCE}}}}],
        "codeFlows": [{"threadFlows": [{"locations": [{"location": {
            "message": {"text": SOURCE},
            "physicalLocation": {"artifactLocation": {"uri": "A.java"},
                                 "region": {"startLine": 1}}}}]}]}],
        "partialFingerprints": {"k": "v"},
    }, {"ruleId": "R", "message": {"id": "default", "arguments": [SOURCE]}}],
}]}


def test_public_profile_removes_code_and_paths(repo_root):
    prof = load_profile("specs/sarif/public-profile.yaml")
    before = residue(DOC, [SOURCE], 8)
    assert before["hits"] > 0
    pub = to_public(DOC, prof)
    assert residue(pub, [SOURCE], 8)["hits"] == 0
    run = pub["runs"][0]
    assert "commandLine" not in run["invocations"][0]
    assert "workingDirectory" not in run["invocations"][0]
    assert "originalUriBaseIds" not in run and "contents" not in run["artifacts"][0]
    r0 = run["results"][0]
    assert r0["message"] == {"text": "R: message removed in public profile"}
    assert r0["locations"][0]["physicalLocation"]["region"] == {"startLine": 1}
    assert r0["partialFingerprints"] == {"k": "v"}
    assert run["results"][1]["message"] == {"id": "default"}
    assert "/home/me" not in str(pub)
    assert DOC["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["snippet"]
