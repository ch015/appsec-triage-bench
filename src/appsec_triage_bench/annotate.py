"""Human annotation tooling (DESIGN §5.3 "사람 검토", §5.2a pair annotation).

This module makes sheets and measures agreement. It never produces labels: those must
come from two people working independently (docs/annotation-guide.md). No label in this
repository has been made by a person yet.

* ``sample_items``: stratified sample of a run's findings → CSV sheet with an empty
  ``label`` column. The gold label and test-case name are kept in a separate key file
  (``<sheet>.key.json``) so annotators do not see them.
* ``agreement``: raw agreement and Cohen's kappa between two filled sheets.
"""

from __future__ import annotations

import csv
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .util import read_json, read_jsonl, write_json

LABELS = ("TP", "FP", "uncertain")
COLUMNS = ("item_id", "finding_id", "tool", "rule_id", "cwe", "file", "start_line",
           "label", "annotator", "minutes", "notes")


def sample_items(run_dir: str, out: str, n: int, seed: int, data_dir: str = "data") -> int:
    run = Path(run_dir)
    findings = {f["finding_id"]: f for f in read_jsonl(run / "findings.jsonl")}
    gold = {g["finding_id"]: g for g in read_jsonl(run / "gold.jsonl")}
    strata: dict[tuple[str, str], list[str]] = defaultdict(list)
    for fid, g in sorted(gold.items()):
        if g["label"] in ("TP", "FP", "incidental"):
            strata[(g["category"] or "-", g["label"])].append(fid)
    rng = random.Random(seed)
    keys = sorted(strata)
    picked: list[str] = []
    per = max(1, n // max(1, len(keys)))
    for k in keys:
        pool = list(strata[k])
        rng.shuffle(pool)
        picked += pool[:per]
    picked = sorted(picked)[:n]
    out_p = Path(out)
    copies = _sanitised_copies(run, data_dir, [gold[fid]["test_case"] for fid in picked],
                               out_p.parent / "files")
    rows, key = [], {}
    for i, fid in enumerate(picked, 1):
        f = findings[fid]
        item = f"A{i:04d}"
        rows.append({"item_id": item, "finding_id": fid, "tool": f["tool"],
                     "rule_id": f["rule_id"], "cwe": " ".join(f"CWE-{c}" for c in f["cwe"]),
                     "file": copies[gold[fid]["test_case"]], "start_line": f["start_line"],
                     "label": "", "annotator": "", "minutes": "", "notes": ""})
        key[item] = {"finding_id": fid, "gold": gold[fid]["label"],
                     "test_case": gold[fid]["test_case"], "original_uri": f["uri"]}
    out_p.parent.mkdir(parents=True, exist_ok=True)
    with out_p.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    write_json(out_p.with_suffix(".key.json"), {"seed": seed, "strata": {
        f"{c}|{lab}": len(v) for (c, lab), v in sorted(strata.items())}, "items": key})
    return len(rows)


def _sanitised_copies(run: Path, data_dir: str, cases: list[str], dest: Path) -> dict[str, str]:
    """Copy the sanitised file of each test case next to the sheet (m-02).

    Annotators read exactly the view methods see: comments blanked, names opaque. Lines
    are preserved, so the sheet's ``start_line`` points at the same line. Returns
    test case → path relative to the sheet."""
    import shutil

    from .pipeline import load_dataset, sanitize_into_cache
    from .sanitize.java import load_or_create_salt

    results = read_json(run / "results.json")
    exp_path = results["experiment"]["path"]
    if exp_path.startswith("external:"):
        raise ValueError("run the sheet generator from the directory the run used, so the "
                         "experiment file can be found")
    from .util import read_yaml

    exp = read_yaml(exp_path)
    ds = load_dataset(exp["dataset"], data_dir)
    salt, _ = load_or_create_salt(data_dir)
    _, san, cache = sanitize_into_cache(ds, exp["sanitize"], data_dir, salt)
    dest.mkdir(parents=True, exist_ok=True)
    out = {}
    for case in sorted(set(cases)):
        rel = san.files[case]
        name = Path(rel).name
        shutil.copyfile(cache / rel, dest / name)
        out[case] = f"{dest.name}/{name}"
    return out


def _read(path: str) -> dict[str, str]:
    with Path(path).open(encoding="utf-8", newline="") as fh:
        return {r["item_id"]: (r.get("label") or "").strip() for r in csv.DictReader(fh)}


def cohen_kappa(a: list[str], b: list[str]) -> float | None:
    n = len(a)
    if n == 0:
        return None
    po = sum(x == y for x, y in zip(a, b, strict=True)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return None if pe == 1 else (po - pe) / (1 - pe)


def agreement(first: str, second: str) -> dict[str, Any]:
    a, b = _read(first), _read(second)
    common = sorted(set(a) & set(b))
    bad = [i for i in common if a[i] not in LABELS or b[i] not in LABELS]
    done = [i for i in common if i not in bad]
    la, lb = [a[i] for i in done], [b[i] for i in done]
    return {"items": len(common), "labelled_by_both": len(done), "missing_or_invalid": len(bad),
            "raw_agreement": (sum(x == y for x, y in zip(la, lb, strict=True)) / len(done)
                              if done else None),
            "cohen_kappa": cohen_kappa(la, lb),
            "complete": not bad and len(common) == len(a) == len(b)}


__all__ = ["sample_items", "agreement", "cohen_kappa", "read_json"]
