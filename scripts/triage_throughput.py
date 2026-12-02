"""Measure `atb triage` throughput on a large synthetic input (README "처리량").

    uv run python scripts/triage_throughput.py OUT_DIR [--results N] [--files F]

Writes a synthetic repository of F source files and three SARIF files (two SAST tools
that partly agree, one SCA tool) with N results in total, runs `atb triage` on them,
then runs it again on a shifted copy with the first triage.json as baseline. Prints
wall time, peak memory (ru_maxrss) and results per second for both runs. The data
is synthetic and says nothing about triage quality, only about speed.
"""

from __future__ import annotations

import argparse
import json
import random
import resource
import sys
import time
from pathlib import Path

from appsec_triage_bench.triage.run import Options, triage

CWES = [89, 78, 22, 79, 327, 330, 502, 611]


def make_repo(root: Path, files: int, lines: int, shift: int) -> list[str]:
    paths = []
    for k in range(files):
        p = root / f"pkg{k % 50}" / f"mod{k}.py"
        p.parent.mkdir(parents=True, exist_ok=True)
        body = [f"# inserted {s}" for s in range(shift)] + [
            f"value_{k}_{i} = call_{i % 17}(arg)" for i in range(lines)]
        p.write_text("\n".join(body) + "\n", encoding="utf-8")
        paths.append(p.relative_to(root).as_posix())
    return paths


def sarif(tool: str, results: list[dict], rules: list[dict]) -> dict:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": rules}},
                                          "results": results}]}


def make_inputs(out: Path, paths: list[str], n: int, shift: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    n_sast = int(n * 0.45)
    a, b = [], []
    for j in range(n_sast):
        uri = paths[j % len(paths)]
        line = 1 + (j * 7) % 190 + shift
        cwe = CWES[j % len(CWES)]
        a.append({"ruleId": f"A{cwe}", "level": "warning", "message": {"text": f"a {j}"},
                  "properties": {"tags": [f"CWE-{cwe}"]},
                  "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                      "region": {"startLine": line}}}]})
        if rng.random() < 0.5:  # the second tool reports about half of the same problems
            b.append({"ruleId": f"B{cwe}", "level": "error", "message": {"text": f"b {j}"},
                      "properties": {"tags": [f"CWE-{cwe}"]},
                      "locations": [{"physicalLocation": {
                          "artifactLocation": {"uri": uri},
                          "region": {"startLine": line + rng.choice([0, 1, 2])}}}]})
    sca, rules = [], []
    for j in range(n - len(a) - len(b)):
        cve = f"CVE-2026-{10000 + j}"
        rules.append({"id": cve, "properties": {"security-severity": "7.5"}})
        sca.append({"ruleId": cve, "message": {"text": f"Package: p{j % 300}\nInstalled "
                                                       f"Version: 1.0\nFixed Version: 1.1"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "requirements.txt"},
                        "region": {"startLine": 1 + j % 300}}}]})
    files = []
    for name, doc in (("a", sarif("ToolA", a, [])), ("b", sarif("ToolB", b, [])),
                      ("sca", sarif("Trivy", sca, rules))):
        p = out / f"{name}.sarif"
        p.write_text(json.dumps(doc), encoding="utf-8")
        files.append(str(p))
    return files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--results", type=int, default=100_000)
    ap.add_argument("--files", type=int, default=2_000)
    a = ap.parse_args()
    out = Path(a.out)
    rows = []
    baseline = None
    for run, shift in (("base", 0), ("head", 3)):
        d = out / run
        repo = d / "repo"
        paths = make_repo(repo, a.files, 200, shift)
        (repo / "requirements.txt").write_text("x\n" * 300)
        files = make_inputs(d, paths, a.results, shift, seed=1)
        t0 = time.perf_counter()
        doc, code, timings = triage(Options(sarif=files, out_dir=str(d / "atb"),
                                             repo=str(repo), baseline=baseline))
        wall = time.perf_counter() - t0
        rows.append({"run": run, "results": doc["summary"]["results"],
                     "issues": doc["summary"]["issues"], "wall_s": round(wall, 1),
                     "results_per_s": round(doc["summary"]["results"] / wall),
                     "baseline": doc["summary"]["baseline"],
                     "sarif_mb": round(sum(Path(f).stat().st_size for f in files) / 1e6, 1)})
        baseline = str(d / "atb" / "triage.json")
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_mb = peak / 1e6 if sys.platform == "darwin" else peak / 1e3
    print(json.dumps({"python": sys.version.split()[0], "peak_rss_mb": round(peak_mb),
                      "runs": rows}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
