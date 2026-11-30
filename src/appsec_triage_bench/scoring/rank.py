"""T2 prioritisation metrics and baselines for SAST findings (DESIGN §6.3, §7.2).

Relevance in v0.2 is binary from the T3 gold: TP = 1, FP = 0 (OWASP Benchmark). The
KEV-based SCA ranking of DESIGN §5.5 is v0.5 and not implemented.

Ties: "expected value over random order" (§6.3) is estimated by averaging each metric
over ``tie_samples`` seeded shuffles of tied items. Without ties the result is exact.
"""

from __future__ import annotations

import math
import random
from collections.abc import Sequence
from typing import Any

K_FIXED = (10, 50)
RECALL_AT = (5, 10, 20)


def _dcg(rels: Sequence[int], k: int) -> float:
    return sum((2 ** r - 1) / math.log2(i + 2) for i, r in enumerate(rels[:k]))


def _metrics_for_order(rels: list[int]) -> dict[str, float | None]:
    n = len(rels)
    pos = sum(rels)
    out: dict[str, float | None] = {}
    ideal = sorted(rels, reverse=True)
    # Named by kind, not by k: when ceil(0.1 n) equals 10 or 50 the names must not collide.
    for name, k in (*((f"nDCG@{kk}", kk) for kk in K_FIXED),
                    ("nDCG@10%", max(1, math.ceil(0.1 * n)))):
        idcg = _dcg(ideal, k)
        out[name] = _dcg(rels, k) / idcg if idcg else None
    if pos:
        hits, ap = 0, 0.0
        for i, r in enumerate(rels):
            if r:
                hits += 1
                ap += hits / (i + 1)
        out["AP"] = ap / pos
        for pct in RECALL_AT:
            k = max(1, math.ceil(pct / 100 * n))
            out[f"Recall@{pct}%"] = sum(rels[:k]) / pos
        need = math.ceil(0.8 * pos)
        hits = 0
        for i, r in enumerate(rels):
            hits += r
            if hits >= need:
                out["Effort@Recall80"] = (i + 1) / n
                break
    else:
        out.update({"AP": None, "Effort@Recall80": None,
                    **{f"Recall@{p}%": None for p in RECALL_AT}})
    return out


def rank_metrics(scores: list[float], rels: list[int], *, seed: int = 0,
                 tie_samples: int = 200) -> dict[str, Any]:
    """Higher score = earlier in the list."""
    items = list(zip(scores, rels, strict=True))
    has_ties = len({s for s, _ in items}) < len(items)
    if not has_ties:
        order = [r for _, r in sorted(items, key=lambda t: -t[0])]
        res = _metrics_for_order(order)
        res["tie_samples"] = 0
    else:
        rng = random.Random(seed)
        acc: dict[str, list[float]] = {}
        for _ in range(tie_samples):
            keyed = [(s, rng.random(), r) for s, r in items]
            order = [r for _, _, r in sorted(keyed, key=lambda t: (-t[0], t[1]))]
            for k, v in _metrics_for_order(order).items():
                if v is not None:
                    acc.setdefault(k, []).append(v)
        res = {k: sum(v) / len(v) for k, v in acc.items()}
        for k in _metrics_for_order([r for _, r in items]):
            res.setdefault(k, None)
        res["tie_samples"] = tie_samples
    res["n"] = len(items)
    res["relevant"] = sum(rels)
    return res


LEVEL_SCORE = {"none": 0.0, "note": 1.0, "warning": 2.0, "error": 3.0}


def level_score(level: str, rank: float | None) -> float:
    """rk-level: SARIF level first, then rank (−1 = unknown) as a tie-breaker."""
    r = rank if rank is not None and rank >= 0 else 0.0
    return LEVEL_SCORE[level] * 1000 + r
