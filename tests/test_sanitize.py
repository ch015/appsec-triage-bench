from collections import Counter

from appsec_triage_bench.sanitize.java import (
    SanitizeSpec,
    detect_clues,
    opaque_id,
    sanitize_cases,
    sanitize_source,
)
from appsec_triage_bench.sanitize.javalex import blank_comments, tokenize

SRC = '''/* header: sqli CWE-89 vulnerable */
package org.example.testcode;
// FLAW: bad source
@WebServlet(value = "/sqli-00/Bench00001")
public class Bench00001 {
    String s = "// not a comment"; char c = '"'; /* multi
       line */ String t = """
       text /* block */
       """;
    void m() { log("Problem executing sqli - Bench00001 Test Case"); }
}
'''


def spec(tmp_path):
    return SanitizeSpec.load("specs/sanitize/benchmark-java.yaml",
                             test_name_pattern=r"Bench\d{5}", test_name_prefix="Bench",
                             categories=["sqli", "xss"], salt="unit-test-salt")


def test_lexer_keeps_strings_and_text_blocks():
    kinds = [(t.kind, t.text) for t in tokenize(SRC) if t.kind in ("comment", "string", "char")]
    assert ("string", '"// not a comment"') in kinds
    assert ("char", "'\"'") in kinds
    assert any(k == "string" and "/* block */" in v for k, v in kinds)
    assert sum(1 for k, _ in kinds if k == "comment") == 3


def test_blank_comments_preserves_lines_and_columns():
    out = blank_comments(SRC)
    assert out.count("\n") == SRC.count("\n")
    assert [len(x) for x in out.split("\n")] == [len(x) for x in SRC.split("\n")]
    assert "CWE-89" not in out and "FLAW" not in out
    assert '"// not a comment"' in out and "/* block */" in out


def test_sanitize_source_rules(repo_root, tmp_path):
    sp = spec(tmp_path)
    hits = Counter()
    out = sanitize_source(SRC, {"Bench00001": "Case000042"}, sp, hits)
    assert out.count("\n") == SRC.count("\n")
    assert "Bench00001" not in out and "Case000042" in out
    assert '"/t/Case000042"' in out
    assert "package org.example.cases;" in out
    assert '"Problem executing op - Case000042 run"' in out
    assert hits["servlet-category-path"] == 1 and hits["diagnostic-category-word"] == 1
    assert detect_clues(out, sp).keys() <= {"vocabulary", "category-word", "truth-word"}
    strict = detect_clues(SRC, sp)
    assert {"test-name", "category-path", "testcode", "cwe-id"} <= strict.keys()


def test_opaque_ids_are_digits_and_stable():
    a = opaque_id("Bench00001", "Case", "salt")
    assert a == opaque_id("Bench00001", "Case", "salt")
    assert a[4:].isdigit() and len(a) == 12  # at least 8 digits
    assert a != opaque_id("Bench00002", "Case", "salt")


def test_sanitize_cases_writes_files_and_reports(repo_root, tmp_path):
    src = tmp_path / "in" / "Bench00001.java"
    src.parent.mkdir()
    src.write_text(SRC)
    res = sanitize_cases({"Bench00001": src}, tmp_path / "out", spec(tmp_path))
    rel = res.files["Bench00001"]
    assert (tmp_path / "out" / rel).exists() and res.alias[rel[6:-5]] == "Bench00001"
    assert res.clues["strict_total"] == 0 and res.line_mismatches == []


def test_name_pattern_colliding_with_opaque_prefix_is_rejected(repo_root, tmp_path):
    sp = SanitizeSpec.load("specs/sanitize/benchmark-java.yaml",
                           test_name_pattern=r"Case\d{5}", test_name_prefix="Kase",
                           categories=["sqli"], salt="s")
    src = tmp_path / "Case00001.java"
    src.write_text("class Case00001 {}\n")
    import pytest

    with pytest.raises(ValueError, match="opaque"):
        sanitize_cases({"Case00001": src}, tmp_path / "out", sp)
