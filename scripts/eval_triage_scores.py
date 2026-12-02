"""How well do `atb triage`'s scores separate real from false findings on a benchmark?

    uv run python scripts/eval_triage_scores.py RUN_DIR TRIAGE_JSON [--split dev|test]
    uv run python scripts/eval_triage_scores.py RUN_DIR TRIAGE_JSON --dev-decisions OUT.yaml

RUN_DIR is an `atb run` result folder (findings.jsonl + gold.jsonl) whose experiment
had exactly one SARIF input; TRIAGE_JSON is `atb triage` output for that same SARIF.
Results are aligned by (run, result) index. Prints ROC AUC (Mann-Whitney, ties = 0.5)
of the FP likelihood (higher = more likely FP) and of the priority score (higher = more
likely TP) over the TP/FP-labelled results, and the TP share per priority bucket.
Scores are hand-set heuristics, not fitted to these labels.

``--dev-decisions`` simulates a team that has triaged half of the code: it writes a
decisions file from the gold labels of the run's *dev* split (FP → false-positive, TP →
accepted-risk). Re-run `atb triage --decisions` with it and evaluate with ``--split test``
to see what the rule-history signal does on the other half.
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path


def auc(pos: list[float], neg: list[float]) -> float | None:
    if not pos or not neg:
        return None
    order = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
    ranks: dict[float, float] = {}
    i = 0
    while i < len(order):
        j = i
        while j < len(order) and order[j][0] == order[i][0]:
            j += 1
        ranks[order[i][0]] = (i + j + 1) / 2
        i = j
    r_pos = sum(ranks[v] for v in pos)
    return (r_pos - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def main() -> int:
    run_dir, triage_json = Path(sys.argv[1]), Path(sys.argv[2])
    opt = dict(zip(sys.argv[3::2], sys.argv[4::2], strict=True))
    gold = {g["finding_id"]: g for g in map(json.loads, (run_dir / "gold.jsonl")
                                            .read_text().splitlines())}
    side = {n: c["split"] for n, c in json.loads((run_dir / "split.json").read_text())
            ["cases"].items()}
    label_at, split_at = {}, {}
    for f in map(json.loads, (run_dir / "findings.jsonl").read_text().splitlines()):
        g = gold[f["finding_id"]]
        label_at[(f["run_index"], f["result_index"])] = g["label"]
        split_at[(f["run_index"], f["result_index"])] = side.get(g["test_case"])
    doc = json.loads(triage_json.read_text())
    if "--dev-decisions" in opt:
        lines = []
        for i in doc["issues"]:
            labs = {label_at.get((m["sarif"]["run"], m["sarif"]["result"]))
                    for m in i["members"]
                    if split_at.get((m["sarif"]["run"], m["sarif"]["result"])) == "dev"}
            if labs in ({"TP"}, {"FP"}):
                st = "false-positive" if labs == {"FP"} else "accepted-risk"
                lines.append(f"- fingerprint: {i['fingerprint']}\n  status: {st}\n"
                             "  reason: simulated from the benchmark's dev-split label\n")
        Path(opt["--dev-decisions"]).write_text("".join(lines), encoding="utf-8")
        print(f"wrote {len(lines)} decisions")
        return 0
    only = opt.get("--split")
    scores: dict[str, list[tuple[float, float, str]]] = defaultdict(list)
    for i in doc["issues"]:
        for m in i["members"]:
            key = (m["sarif"]["run"], m["sarif"]["result"])
            lab = label_at.get(key)
            if only and split_at.get(key) != only:
                continue
            if lab in ("TP", "FP"):
                scores[lab].append((i["fp_likelihood"]["score"], i["priority"]["score"],
                                    i["priority"]["bucket"]))
    tp, fp = scores["TP"], scores["FP"]
    by_bucket: dict[str, Counter] = defaultdict(Counter)
    for lab, rows in scores.items():
        for _, _, b in rows:
            by_bucket[b][lab] += 1
    out = {
        "labelled": {"TP": len(tp), "FP": len(fp)},
        "auc_fp_likelihood_detects_FP": auc([x[0] for x in fp], [x[0] for x in tp]),
        "auc_priority_detects_TP": auc([x[1] for x in tp], [x[1] for x in fp]),
        "distinct_fp_likelihood_values": len({x[0] for x in tp + fp}),
        "tp_share_by_bucket": {b: {"n": c["TP"] + c["FP"],
                                   "tp_share": round(c["TP"] / (c["TP"] + c["FP"]), 3)}
                               for b, c in sorted(by_bucket.items())},
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
