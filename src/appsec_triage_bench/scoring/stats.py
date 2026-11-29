"""Cluster bootstrap, paired permutation test and Holm correction (DESIGN §6.5).

The resampling unit is the cluster (template group for OWASP Benchmark), not the
finding. Per-cluster confusion counts are precomputed, so a resample is a sum of
cluster count vectors. ``random.Random(seed)`` makes every result reproducible.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from typing import Any

from .fp import COUNT_KEYS, metrics

MetricFn = Callable[[dict[str, int]], float | None]
UNSTABLE_BELOW = 30


def metric_fn(name: str) -> MetricFn:
    return lambda c: metrics(c)[name]


def _sum(cluster_counts: list[dict[str, int]], idx: list[int]) -> dict[str, int]:
    out = dict.fromkeys(COUNT_KEYS, 0)
    for i in idx:
        cc = cluster_counts[i]
        for k in COUNT_KEYS:
            out[k] += cc[k]
    return out


def _percentile(sorted_vals: list[float], q: float) -> float:
    pos = q * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def bootstrap_ci(cluster_counts: list[dict[str, int]], fn: MetricFn, *, iterations: int,
                 seed: int, alpha: float = 0.05) -> dict[str, Any]:
    k = len(cluster_counts)
    out: dict[str, Any] = {"clusters": k, "iterations": iterations, "seed": seed,
                           "unstable": k < UNSTABLE_BELOW, "lo": None, "hi": None,
                           "undefined_resamples": 0}
    if k == 0:
        return out
    rng = random.Random(seed)
    vals = []
    for _ in range(iterations):
        v = fn(_sum(cluster_counts, [rng.randrange(k) for _ in range(k)]))
        if v is None:
            out["undefined_resamples"] += 1
        else:
            vals.append(v)
    if vals:
        vals.sort()
        out["lo"], out["hi"] = _percentile(vals, alpha / 2), _percentile(vals, 1 - alpha / 2)
    return out


def paired_bootstrap_diff(a: list[dict[str, int]], b: list[dict[str, int]], fn: MetricFn, *,
                          iterations: int, seed: int, alpha: float = 0.05) -> dict[str, Any]:
    """CI of fn(A) - fn(B); a[i] and b[i] are the same cluster under two methods."""
    if len(a) != len(b):
        raise ValueError("paired clusters must align")
    k = len(a)
    rng = random.Random(seed)
    vals = []
    undefined = 0
    for _ in range(iterations):
        idx = [rng.randrange(k) for _ in range(k)]
        va, vb = fn(_sum(a, idx)), fn(_sum(b, idx))
        if va is None or vb is None:
            undefined += 1
        else:
            vals.append(va - vb)
    vals.sort()
    full = list(range(k))
    fa, fb = fn(_sum(a, full)), fn(_sum(b, full))
    return {"diff": fa - fb if fa is not None and fb is not None else None,
            "lo": _percentile(vals, alpha / 2) if vals else None,
            "hi": _percentile(vals, 1 - alpha / 2) if vals else None,
            "clusters": k, "iterations": iterations, "seed": seed,
            "undefined_resamples": undefined, "unstable": k < UNSTABLE_BELOW}


def paired_permutation(a: list[dict[str, int]], b: list[dict[str, int]], fn: MetricFn, *,
                       iterations: int, seed: int) -> dict[str, Any]:
    """Two-sided test of fn(A) = fn(B) by swapping the two methods' counts per cluster.

    Permutations where the metric is undefined for either side are dropped from both
    the numerator and the denominator and counted in ``undefined_resamples`` (I-15):
    p = (extreme + 1) / (valid + 1).
    """
    k = len(a)
    full = list(range(k))
    fa, fb = fn(_sum(a, full)), fn(_sum(b, full))
    if fa is None or fb is None:
        return {"observed": None, "p_value": None, "iterations": iterations, "seed": seed,
                "extreme": None, "undefined_resamples": None}
    obs = abs(fa - fb)
    rng = random.Random(seed)
    extreme = undefined = 0
    for _ in range(iterations):
        sa, sb = [], []
        for i in range(k):
            if rng.random() < 0.5:
                sa.append(a[i])
                sb.append(b[i])
            else:
                sa.append(b[i])
                sb.append(a[i])
        va, vb = fn(_sum(sa, full)), fn(_sum(sb, full))
        if va is None or vb is None:
            undefined += 1
        elif abs(va - vb) >= obs - 1e-12:
            extreme += 1
    valid = iterations - undefined
    return {"observed": fa - fb, "p_value": (extreme + 1) / (valid + 1),
            "iterations": iterations, "seed": seed, "extreme": extreme,
            "undefined_resamples": undefined}


def holm(pvalues: dict[str, float | None]) -> dict[str, float | None]:
    """Holm step-down adjusted p-values (None entries are passed through)."""
    items = sorted(((p, k) for k, p in pvalues.items() if p is not None))
    m = len(items)
    adjusted: dict[str, float | None] = {k: None for k, p in pvalues.items() if p is None}
    running = 0.0
    for i, (p, k) in enumerate(items):
        running = max(running, min(1.0, (m - i) * p))
        adjusted[k] = running
    return adjusted
