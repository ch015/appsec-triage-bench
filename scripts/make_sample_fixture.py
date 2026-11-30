"""Generate the synthetic sample dataset in ``examples/sample/`` (MIT, written for this project).

Nothing here is copied from OWASP Benchmark, Juliet or any tool. The Java files are
small hand-designed servlet-like snippets shaped like OWASP-Benchmark test cases
(one intended weakness per file, an expected-results CSV in the same column layout),
and ``scan/fixture-sast.sarif`` is the output of an imaginary SAST tool
"fixture-sast" whose behaviour is defined below. The Java is illustrative and is
not meant to compile.

Usage (from the repository root):
    uv run python scripts/make_sample_fixture.py            # (re)write examples/sample
    uv run python scripts/make_sample_fixture.py --check    # exit 1 if files differ

The output is deterministic; tests/test_sample_fixture.py runs the --check mode.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "examples" / "sample"

SOURCES = {
    "parameter": 'request.getParameter("p")',
    "header": 'request.getHeader("X-Input")',
    "cookies": 'request.getCookies() == null ? "" : request.getCookies()[0].getValue()',
}

# category: (cwe, {sink name: statement template using `value`})
CATEGORIES = {
    "cmdi": (78, {
        "exec-array": 'Runtime.getRuntime().exec(new String[] {"sh", "-c", "echo " + value});',
        "exec": 'Runtime.getRuntime().exec("echo " + value);',
        "process-builder": 'new ProcessBuilder("echo", value).start();',
    }),
    "ldapi": (90, {
        "search": 'ctx.search("ou=people", "(uid=" + value + ")", new SearchControls());',
        "lookup": 'ctx.lookup("cn=" + value + ",ou=people");',
        "list": 'ctx.list("ou=" + value);',
    }),
    "pathtraver": (22, {
        "file": 'java.io.File f = new java.io.File("/srv/files/" + value);',
        "file-input-stream": 'java.io.InputStream in = new java.io.FileInputStream("/srv/files/" + value);',
        "nio-paths-get": 'java.nio.file.Path pth = java.nio.file.Paths.get("/srv/files", value);',
    }),
    "sqli": (89, {
        "execute-query": 'stmt.executeQuery("SELECT * FROM users WHERE name = \'" + value + "\'");',
        "execute-update": 'stmt.executeUpdate("UPDATE users SET seen = 1 WHERE name = \'" + value + "\'");',
        "prepare-statement": 'conn.prepareStatement("SELECT * FROM users WHERE name = \'" + value + "\'");',
    }),
    "xss": (79, {
        "writer-print": 'response.getWriter().print("<p>" + value + "</p>");',
        "writer-write": 'response.getWriter().write("<p>" + value + "</p>");',
        "writer-format": 'response.getWriter().format("<p>%s</p>", value);',
    }),
    "xpathi": (643, {
        "compile": 'xp.compile("/users/user[@name=\'" + value + "\']").evaluate(doc);',
        "evaluate": 'xp.evaluate("/users/user[@name=\'" + value + "\']", doc);',
        "evaluate-expression": 'xp.evaluateExpression("/users/user[@name=\'" + value + "\']", doc, String.class);',
    }),
    "trustbound": (501, {
        "session-put-value": 'request.getSession().putValue("user", value);',
        "session-set-attribute": 'request.getSession().setAttribute("user", value);',
        "context-set-attribute": 'getServletContext().setAttribute("user", value);',
    }),
    "hash": (328, {
        "message-digest": 'java.security.MessageDigest.getInstance(alg).digest(value.getBytes());',
        "mac": 'javax.crypto.Mac.getInstance("Hmac" + alg.replace("-", "")).doFinal(value.getBytes());',
        "digest-helper": 'Digests.of(alg).digest(value.getBytes());',
    }),
}

# Four variants per (category, source, sink). For injection categories the first two
# carry input to the sink (real), the last two do not (not real). For hash the
# algorithm decides: MD5/SHA-1 real, SHA-256/SHA-512 not real.
VARIANTS = ["direct", "concat", "overwritten", "dead-branch"]
HASH_ALG = {"direct": "MD5", "concat": "SHA-1", "overwritten": "SHA-256", "dead-branch": "SHA-512"}


def propagation(variant: str) -> list[str]:
    if variant == "direct":
        return ["String value = input;"]
    if variant == "concat":
        return ["StringBuilder sb = new StringBuilder();", 'sb.append("id-").append(input);',
                "String value = sb.toString();"]
    if variant == "overwritten":
        return ["String value = input;", 'value = "constant-value";']
    return ['String value = ((7 * 3) > 100) ? input : "constant-value";']


def java_source(name: str, category: str, source: str, sink: str, variant: str) -> tuple[str, int]:
    cwe, sinks = CATEGORIES[category]
    body = [f"String input = {SOURCES[source]};"]
    if category == "hash":
        body.append(f'String alg = "{HASH_ALG[variant]}";')
        body += ["String value = input;"]
    else:
        body += propagation(variant)
    body.append(sinks[sink])
    lines = [
        "/*",
        f" * Synthetic sample case for appsec-triage-bench. Category {category}, CWE-{cwe}.",
        " * Written for this project (MIT). Not taken from any benchmark.",
        " */",
        "package org.example.sample.testcode;",
        "",
        "import java.io.IOException;",
        "import javax.servlet.ServletException;",
        "import javax.servlet.annotation.WebServlet;",
        "import javax.servlet.http.HttpServlet;",
        "import javax.servlet.http.HttpServletRequest;",
        "import javax.servlet.http.HttpServletResponse;",
        "",
        f'@WebServlet(value = "/{category}-00/{name}")',
        f"public class {name} extends HttpServlet {{",
        "",
        "    @Override",
        "    public void doPost(HttpServletRequest request, HttpServletResponse response)",
        "            throws ServletException, IOException {",
        "        try {",
    ]
    lines += [f"            {stmt}" for stmt in body]
    sink_line = len(lines)  # 1-based number of the last body line (the sink)
    lines += [
        "        } catch (Exception e) {",
        "            throw new ServletException(e); // sample cases keep error handling minimal",
        "        }",
        "    }",
        "",
        # A second method after doPost (so sink lines do not move) lets the T1
        # "reorder-methods" perturbation apply to every sample case.
        "    @Override",
        "    public void doGet(HttpServletRequest request, HttpServletResponse response)",
        "            throws ServletException, IOException {",
        "        doPost(request, response);",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n", sink_line


def real(category: str, variant: str) -> bool:
    return variant in ("direct", "concat")


def build():
    files: dict[str, str] = {}
    csv_rows = ["# test name, category, real vulnerability, cwe, synthetic sample 0.1, 2026-11-29"]
    results = []
    n = 0
    rules = {}

    def rule(rid: str, name: str, cwe: int | None, level: str) -> int:
        if rid not in rules:
            entry = {"id": rid, "name": name,
                     "shortDescription": {"text": f"{name} (fixture-sast)"},
                     "defaultConfiguration": {"level": level}}
            if cwe:
                entry["relationships"] = [{"target": {"id": str(cwe),
                                                      "toolComponent": {"name": "CWE"}},
                                           "kinds": ["superset"]}]
            rules[rid] = (len(rules), entry)
        return rules[rid][0]

    for category in CATEGORIES:
        cwe, sinks = CATEGORIES[category]
        for source in SOURCES:
            for s_i, sink in enumerate(sinks):
                for variant in VARIANTS:
                    n += 1
                    name = f"SampleCase{n:05d}"
                    src, sink_line = java_source(name, category, source, sink, variant)
                    path = f"src/cases/{name}.java"
                    files[path] = src
                    csv_rows.append(f"{name},{category},{str(real(category, variant)).lower()},{cwe}")
                    up = category.upper()
                    loc = {"physicalLocation": {
                        "artifactLocation": {"uri": path, "uriBaseId": "SRCROOT"},
                        "region": {"startLine": sink_line,
                                   "snippet": {"text": src.splitlines()[sink_line - 1].strip()}}}}
                    # Rule A: taint rule, path-insensitive → also fires on the dead branch.
                    if category == "hash":
                        weak = HASH_ALG[variant] in ("MD5", "SHA-1")
                        idx = rule("FX_WEAK_HASH", "WeakHashAlgorithm", cwe, "warning")
                        res = {"ruleId": "FX_WEAK_HASH", "ruleIndex": idx,
                               "message": {"text": f"Hash algorithm {HASH_ALG[variant]} may be weak"},
                               "locations": [loc]}
                        if weak:
                            res["level"] = "error"
                        elif s_i == 2:
                            res["level"] = "note"
                        results.append(res)
                        continue
                    if variant != "overwritten":
                        idx = rule(f"FX_{up}_TAINT", f"{category}TaintedFlow", cwe, "error")
                        res = {"ruleId": f"FX_{up}_TAINT", "ruleIndex": idx,
                               "message": {"text": f"Untrusted data reaches {sink}: "
                                                   f"{sinks[sink][:40]}"},
                               "locations": [loc],
                               "codeFlows": [{"threadFlows": [{"locations": [
                                   {"location": {"physicalLocation": {
                                       "artifactLocation": {"uri": path, "uriBaseId": "SRCROOT"},
                                       "region": {"startLine": 21}},
                                       "message": {"text": f"String input = {SOURCES[source]};"}}},
                                   {"location": {"physicalLocation": {
                                       "artifactLocation": {"uri": path, "uriBaseId": "SRCROOT"},
                                       "region": {"startLine": sink_line}},
                                       "message": {"text": "sink"}}}]}]}]}
                        if variant == "dead-branch" and source == "cookies":
                            res.pop("ruleIndex")  # exercise ruleId-only lookup
                        results.append(res)
                    # Rule B: sink-pattern rule; fires on constants and on every third sink.
                    if variant == "overwritten" or s_i == 2:
                        idx = rule(f"FX_{up}_SINK", f"{category}DangerousApi", cwe, "warning")
                        res = {"ruleId": f"FX_{up}_SINK", "ruleIndex": idx,
                               "message": {"text": f"Call to {sink} with a non-constant argument"},
                               "locations": [loc]}
                        if variant == "direct" and source == "header":
                            res["rank"] = 70.0
                        results.append(res)
                    # Incidental: an information-exposure finding in every 7th case.
                    if n % 7 == 0:
                        idx = rule("FX_ERROR_DETAILS", "ErrorDetailsExposed", 209, "note")
                        results.append({"ruleId": "FX_ERROR_DETAILS", "ruleIndex": idx,
                                        "message": {"text": "Exception may expose details"},
                                        "locations": [{"physicalLocation": {
                                            "artifactLocation": {"uri": path, "uriBaseId": "SRCROOT"},
                                            "region": {"startLine": sink_line + 2},
                                            "contextRegion": {"startLine": sink_line + 1,
                                                              "endLine": sink_line + 3,
                                                              "snippet": {"text": "throw new ServletException(e);"}}}}]})
    helper = (
        "package org.example.sample.helpers;\n\n"
        "public final class Digests {\n"
        "    private final String alg;\n\n"
        "    private Digests(String alg) {\n"
        "        this.alg = alg;\n"
        "    }\n\n"
        "    public static Digests of(String alg) {\n"
        "        return new Digests(alg);\n"
        "    }\n\n"
        "    public byte[] digest(byte[] data) throws Exception {\n"
        "        return java.security.MessageDigest.getInstance(alg).digest(data);\n"
        "    }\n"
        "}\n"
    )
    files["src/helpers/Digests.java"] = helper
    idx_style = rule("FX_STYLE_FINAL", "FieldCouldBeFinal", None, "warning")
    idx_hash = rule("FX_WEAK_HASH", "WeakHashAlgorithm", 328, "warning")
    for line in (4, 14):
        results.append({"ruleId": "FX_STYLE_FINAL", "ruleIndex": idx_style,
                        "message": {"text": "Field could be final"},
                        "provenance": {"invocationIndex": 0},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": "src/helpers/Digests.java",
                                                 "uriBaseId": "SRCROOT"},
                            "region": {"startLine": line}}}]})
    results.append({"ruleId": "FX_WEAK_HASH", "ruleIndex": idx_hash, "kind": "review",
                    "message": {"text": "Algorithm chosen at run time; review"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "src/helpers/Digests.java",
                                             "uriBaseId": "SRCROOT"},
                        "region": {"startLine": 14}}}]})
    sarif = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "fixture-sast", "version": "0.1.0", "semanticVersion": "0.1.0",
                "informationUri": "https://github.com/ch015/appsec-triage-bench",
                "rules": [entry for _, entry in sorted(rules.values(), key=lambda t: t[0])],
            }},
            "taxonomies": [{"name": "CWE", "version": "4.21",
                            "taxa": [{"id": str(c)} for c in sorted(
                                {CATEGORIES[k][0] for k in CATEGORIES} | {209})]}],
            "invocations": [{
                "executionSuccessful": True,
                "commandLine": "fixture-sast --out /home/someone/scan.sarif src",
                "ruleConfigurationOverrides": [{
                    "descriptor": {"id": "FX_STYLE_FINAL"},
                    "configuration": {"level": "note"}}],
            }],
            "originalUriBaseIds": {"SRCROOT": {"uri": "file:///home/someone/sample/"}},
            "results": results,
        }],
    }
    files["expectedresults-sample.csv"] = "\n".join(csv_rows) + "\n"
    files["scan/fixture-sast.sarif"] = json.dumps(sarif, indent=2, sort_keys=True) + "\n"
    return files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
    out = Path(args.out)
    files = build()
    if args.check:
        bad = [p for p, text in files.items()
               if not (out / p).is_file() or (out / p).read_text(encoding="utf-8") != text]
        extra = sorted(str(p.relative_to(out)) for p in (out / "src").rglob("*.java")
                       if p.relative_to(out).as_posix() not in files) if out.exists() else []
        if bad or extra:
            print(f"fixture differs: {len(bad)} changed/missing, {len(extra)} extra", file=sys.stderr)
            return 1
        print(f"fixture matches ({len(files)} files)")
        return 0
    for p, text in files.items():
        target = out / p
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    print(f"wrote {len(files)} files to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
