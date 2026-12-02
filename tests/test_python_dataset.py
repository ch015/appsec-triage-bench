"""v0.3: Python lexer, Python sanitising, per-tool rule CWE remap (BenchmarkPython)."""

import ast
from collections import Counter

from appsec_triage_bench.cwe import CategoryMap
from appsec_triage_bench.sanitize.java import SanitizeSpec, sanitize_cases, sanitize_source
from appsec_triage_bench.sanitize.pylex import blank_comments, tokenize

SRC = '''\'\'\'
OWASP Benchmark for Python v0.1 - header names the benchmark
\'\'\'
import hashlib  # weak hash: vulnerable!

def init(app):
\t@app.route('/benchmark/hash-00/Bench00001', methods=['POST'])
\tdef Bench00001_post():
\t\tparam = request.cookies.get("Bench00001", "x")  # FLAW
\t\tRESPONSE = f'Parameter: {", ".join([param, 'a#b'])} done'
\t\ts = r"raw \\" still" + "#not a comment"
\t\tt = """
\t\tnot a docstring because it follows an assignment
\t\t"""
\t\treturn RESPONSE
'''


def pyspec():
    return SanitizeSpec.load("specs/sanitize/benchmark-python.yaml",
                             test_name_pattern=r"Bench\d{5}", test_name_prefix="Bench",
                             categories=["hash", "xss"], salt="unit-test-salt")


def test_pylex_strings_comments_and_pep701_fstrings(repo_root):
    toks = tokenize(SRC)
    strings = [t.text for t in toks if t.kind == "string"]
    comments = [t.text for t in toks if t.kind == "comment"]
    assert comments == ["# weak hash: vulnerable!", "# FLAW"]
    # A 3.12 f-string that reuses its own quote inside a replacement field is one token.
    assert "f'Parameter: {\", \".join([param, 'a#b'])} done'" in strings
    assert 'r"raw \\" still"' in strings and '"#not a comment"' in strings
    assert "".join(t.text for t in toks) == SRC


def test_python_blank_comments_keeps_lines_and_code(repo_root):
    out = blank_comments(SRC)
    assert out.count("\n") == SRC.count("\n")
    assert [len(x) for x in out.split("\n")] == [len(x) for x in SRC.split("\n")]
    assert "vulnerable" not in out and "FLAW" not in out and "OWASP" not in out
    assert "'a#b'" in out and '"#not a comment"' in out
    assert "not a docstring" in out  # only a line-starting triple-quoted string is blanked


def test_python_sanitize_source_and_parse(repo_root):
    sp = pyspec()
    assert sp.language == "python"
    out = sanitize_source(SRC, {"Bench00001": "Case000042"}, sp, Counter())
    assert "Bench00001" not in out and "/app/t/Case000042" in out
    ast.parse(out)  # still valid Python 3.12


def test_python_cases_get_py_extension(repo_root, tmp_path):
    src = tmp_path / "Bench00001.py"
    src.write_text(SRC, encoding="utf-8")
    res = sanitize_cases({"Bench00001": src}, tmp_path / "out", pyspec())
    assert res.files["Bench00001"].endswith(".py")
    assert res.clues["strict_total"] == 0 and not res.line_mismatches


def test_tool_rule_cwe_remap(repo_root):
    m = CategoryMap.load("specs/cwe/benchmark-python.yaml")
    assert m.remap("Bandit", "B307", [78]) == [94]
    assert m.remap("bandit", "B324", [327]) == [328]
    assert m.remap("Bandit", "B608", [89]) == [89]       # not in the table: unchanged
    assert m.remap("Semgrep OSS", "B307", [78]) == [78]  # other tools: unchanged
    assert m.matches("codeinj", m.remap("Bandit", "B102", [78]))
