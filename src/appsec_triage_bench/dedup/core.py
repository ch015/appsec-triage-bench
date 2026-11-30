"""T1 de-duplication baselines and metrics (DESIGN §6.2, §7.2).

Clustering (one snapshot, possibly several tools):
  dd-none      every finding alone (lower bound)
  dd-exact     same (tool, rule, uri, start line)
  dd-fp        same fingerprint: SARIF ``fingerprints`` → ``partialFingerprints`` →
               own content fingerprint (tool, rule, uri, whitespace-normalised flagged
               line text, occurrence index). Never across tools (keys differ by tool).
  dd-loc-cwe   same uri, a shared CWE, start lines within ``window`` (across tools;
               single-linkage via union-find)

Tracking (base → revision of the same tool): the same keys decide which base finding a
revision finding continues; dd-loc-cwe pairs greedily by line distance.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from itertools import combinations
from pathlib import PurePosixPath
from typing import Any

from ..model import Finding
from ..util import sha256_text

METHODS = ("dd-none", "dd-exact", "dd-fp", "dd-loc-cwe")


def stem(uri: str | None) -> str | None:
    return PurePosixPath(uri).stem if uri else None


def own_fingerprint(f: Finding, line_text: str | None, occurrence: int) -> str:
    norm = re.sub(r"\s+", " ", line_text or "").strip()
    return "own:" + sha256_text("\x1f".join(
        [f.tool, f.rule_id or "", f.uri or "", norm, str(occurrence)]))[:24]


def fingerprints(findings: list[Finding], line_of: Callable[[Finding], str | None]
                 ) -> dict[str, str]:
    """finding_id → fingerprint used by dd-fp (native first, own as fallback)."""
    out: dict[str, str] = {}
    seen: Counter[tuple] = Counter()
    for f in sorted(findings, key=lambda x: (x.tool, x.uri or "", x.start_line or 0,
                                            x.start_col or 0, x.rule_id or "", x.finding_id)):
        # Native and partial fingerprints are scoped by (tool, rule, uri): CodeQL's
        # primaryLocationLineHash hashes line *content* only, so identical lines in
        # different files collide (seen on BenchmarkJava, 2026-11-30).
        scope = f"{f.tool}:{f.rule_id}:{f.uri}"
        if f.fingerprints:
            k = sorted(f.fingerprints)[0]
            out[f.finding_id] = f"native:{scope}:{k}:{f.fingerprints[k]}"
        elif f.partial_fingerprints:
            k = sorted(f.partial_fingerprints)[0]
            out[f.finding_id] = f"partial:{scope}:{k}:{f.partial_fingerprints[k]}"
        else:
            text = line_of(f)
            key = (f.tool, f.rule_id, f.uri, re.sub(r"\s+", " ", text or "").strip())
            seen[key] += 1
            out[f.finding_id] = own_fingerprint(f, text, seen[key])
    return out


class _UF:
    def __init__(self, items):
        self.p = {x: x for x in items}

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            lo, hi = sorted((ra, rb))
            self.p[hi] = lo


def cluster(method: str, findings: list[Finding], fps: dict[str, str], window: int
            ) -> dict[str, str]:
    """finding_id → cluster id."""
    ids = [f.finding_id for f in findings]
    uf = _UF(ids)
    if method == "dd-none":
        pass
    elif method in ("dd-exact", "dd-fp"):
        groups: dict[Any, list[str]] = defaultdict(list)
        for f in findings:
            key = ((f.tool, f.rule_id, f.uri, f.start_line) if method == "dd-exact"
                   else fps[f.finding_id])
            groups[key].append(f.finding_id)
        for members in groups.values():
            for m in members[1:]:
                uf.union(members[0], m)
    elif method == "dd-loc-cwe":
        by_uri: dict[str | None, list[Finding]] = defaultdict(list)
        for f in findings:
            by_uri[f.uri].append(f)
        for fs in by_uri.values():
            for a, b in combinations(sorted(fs, key=lambda x: x.finding_id), 2):
                if (a.start_line is not None and b.start_line is not None
                        and abs(a.start_line - b.start_line) <= window
                        and set(a.cwe) & set(b.cwe)):
                    uf.union(a.finding_id, b.finding_id)
    else:
        raise KeyError(method)
    return {i: uf.find(i) for i in ids}


# ---------------------------------------------------------------- clustering metrics
def _pairs(assign: dict[str, str]) -> set[tuple[str, str]]:
    by: dict[str, list[str]] = defaultdict(list)
    for i, c in assign.items():
        by[c].append(i)
    return {tuple(sorted(p)) for m in by.values() for p in combinations(sorted(m), 2)}


def _ratio(a: float, b: float) -> float | None:
    return a / b if b else None


def cluster_metrics(pred: dict[str, str], gold: dict[str, str],
                    tp_ids: set[str] | None = None) -> dict[str, Any]:
    """Pairwise/B³ P,R,F1, ARI, over-merge rate, TP masking, reduction ratios.
    Only items present in ``gold`` are scored."""
    items = sorted(gold)
    pred = {i: pred[i] for i in items}
    pp, gp = _pairs(pred), _pairs(gold)
    inter = len(pp & gp)
    p, r = _ratio(inter, len(pp)), _ratio(inter, len(gp))
    f1 = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    pc: dict[str, set[str]] = defaultdict(set)
    gc: dict[str, set[str]] = defaultdict(set)
    for i in items:
        pc[pred[i]].add(i)
        gc[gold[i]].add(i)
    n = len(items)
    b3p = sum(len(pc[pred[i]] & gc[gold[i]]) / len(pc[pred[i]]) for i in items) / n if n else None
    b3r = sum(len(pc[pred[i]] & gc[gold[i]]) / len(gc[gold[i]]) for i in items) / n if n else None
    b3f = 2 * b3p * b3r / (b3p + b3r) if b3p and b3r else None
    mixed = [c for c, m in pc.items() if len({gold[i] for i in m}) > 1]
    masking = 0
    if tp_ids is not None:
        for c in mixed:
            golds = {gold[i] for i in pc[c]}
            tp_g = {g for g in golds if any(i in tp_ids for i in gc[g])}
            if tp_g and golds - tp_g:
                masking += 1
    return {
        "items": n, "pred_clusters": len(pc), "gold_clusters": len(gc),
        "pairwise_P": p, "pairwise_R": r, "pairwise_F1": f1,
        "B3_P": b3p, "B3_R": b3r, "B3_F1": b3f, "ARI": ari(pred, gold),
        "over_merge_rate": _ratio(len(mixed), len(pc)), "over_merged_clusters": len(mixed),
        "tp_masking_clusters": masking if tp_ids is not None else None,
        "reduction_ratio": 1 - len(pc) / n if n else None,
        "reduction_ratio_gold": 1 - len(gc) / n if n else None,
    }


def ari(pred: dict[str, str], gold: dict[str, str]) -> float | None:
    items = sorted(gold)
    n = len(items)
    if n < 2:
        return None
    table: Counter[tuple[str, str]] = Counter((pred[i], gold[i]) for i in items)
    a = Counter(pred[i] for i in items)
    b = Counter(gold[i] for i in items)

    def c2(x: int) -> float:
        return x * (x - 1) / 2

    s_ij = sum(c2(v) for v in table.values())
    s_a = sum(c2(v) for v in a.values())
    s_b = sum(c2(v) for v in b.values())
    expected = s_a * s_b / c2(n)
    maximum = (s_a + s_b) / 2
    if math.isclose(maximum, expected):
        return None
    return (s_ij - expected) / (maximum - expected)


# ---------------------------------------------------------------- tracking
def track(method: str, base: list[Finding], rev: list[Finding], fp_base: dict[str, str],
          fp_rev: dict[str, str], window: int) -> dict[str, str]:
    """revision finding_id → matched base finding_id (absent key = predicted new)."""
    out: dict[str, str] = {}
    used: set[str] = set()
    if method == "dd-none":
        return out
    if method in ("dd-exact", "dd-fp"):
        def key(f, fps):
            return ((f.tool, f.rule_id, f.uri, f.start_line) if method == "dd-exact"
                    else fps[f.finding_id])

        index: dict[Any, list[str]] = defaultdict(list)
        for f in sorted(base, key=lambda x: x.finding_id):
            index[key(f, fp_base)].append(f.finding_id)
        for g in sorted(rev, key=lambda x: x.finding_id):
            for cand in index.get(key(g, fp_rev), []):
                if cand not in used:
                    out[g.finding_id] = cand
                    used.add(cand)
                    break
        return out
    if method == "dd-loc-cwe":
        cands = []
        for g in rev:
            for f in base:
                if (f.tool == g.tool and f.uri == g.uri and f.rule_id == g.rule_id
                        and f.start_line is not None and g.start_line is not None
                        and abs(f.start_line - g.start_line) <= window):
                    cands.append((abs(f.start_line - g.start_line), g.finding_id, f.finding_id))
        for _, gid, fid in sorted(cands):
            if gid not in out and fid not in used:
                out[gid] = fid
                used.add(fid)
        return out
    raise KeyError(method)


def tracking_metrics(pred: dict[str, str], gold: dict[str, str], base_ids: list[str],
                     rev_ids: list[str]) -> dict[str, Any]:
    """Two accuracies over base ∪ revision findings, each finding counted once (m-07).

    * ``state_accuracy`` (DESIGN §6.2): predicted state {matched, new, absent} equals the
      gold state.
    * ``pair_accuracy`` (stricter): a revision finding is right only if its predicted
      partner is the gold partner (or both say "new"); a base finding only if it is
      matched to its gold partner (or both say "absent"). ``tracking_accuracy`` keeps
      this stricter value for continuity with v0.2.
    """
    inv_pred = {v: k for k, v in pred.items()}
    inv_gold = {v: k for k, v in gold.items()}
    states = ("matched", "new", "absent")
    conf = {g: dict.fromkeys(states, 0) for g in states}
    pair_ok = state_ok = 0
    for r in rev_ids:
        gs = "matched" if r in gold else "new"
        ps = "matched" if r in pred else "new"
        conf[gs][ps] += 1
        state_ok += int(gs == ps)
        pair_ok += int(gold.get(r) == pred.get(r))
    for b in base_ids:
        gs = "matched" if b in inv_gold else "absent"
        ps = "matched" if b in inv_pred else "absent"
        if gs == "absent":
            conf[gs][ps] += 1
        state_ok += int(gs == ps)
        pair_ok += int(inv_gold.get(b) == inv_pred.get(b))
    total = len(base_ids) + len(rev_ids)
    return {"tracking_accuracy": _ratio(pair_ok, total), "pair_accuracy": _ratio(pair_ok, total),
            "state_accuracy": _ratio(state_ok, total), "items": total,
            "confusion_gold_by_pred": conf}
