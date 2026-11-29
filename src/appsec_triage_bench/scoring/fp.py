"""T3 false-positive judgement metrics (DESIGN §6.1).

``review`` counts as kept for binary metrics (a person still looks at it).
Undefined ratios are ``None`` ("N/A"), never 0.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Any

COUNT_KEYS = ("TP_k", "TP_r", "FN_s", "FP_k", "FP_r", "TN_s")


def counts(pairs: Iterable[tuple[str, str]]) -> dict[str, int]:
    """pairs of (label TP|FP, decision keep|review|suppress)."""
    c = dict.fromkeys(COUNT_KEYS, 0)
    table = {("TP", "keep"): "TP_k", ("TP", "review"): "TP_r", ("TP", "suppress"): "FN_s",
             ("FP", "keep"): "FP_k", ("FP", "review"): "FP_r", ("FP", "suppress"): "TN_s"}
    for label, decision in pairs:
        c[table[(label, decision)]] += 1
    return c


def add_counts(a: dict[str, int], b: dict[str, int]) -> dict[str, int]:
    return {k: a[k] + b[k] for k in COUNT_KEYS}


def _ratio(num: float, den: float) -> float | None:
    return num / den if den else None


def metrics(c: dict[str, int], lambdas: tuple[int, ...] = (10, 100, 1000)) -> dict[str, Any]:
    keep_tp = c["TP_k"] + c["TP_r"]
    keep_fp = c["FP_k"] + c["FP_r"]
    fn, tn = c["FN_s"], c["TN_s"]
    n_tp, n_fp = keep_tp + fn, keep_fp + tn
    n = n_tp + n_fp
    fprr = _ratio(tn, n_fp)
    tplr = _ratio(fn, n_tp)
    j = fprr - tplr if fprr is not None and tplr is not None else None
    den = (keep_tp + keep_fp) * (keep_tp + fn) * (tn + keep_fp) * (tn + fn)
    mcc = (keep_tp * tn - keep_fp * fn) / math.sqrt(den) if den else None
    return {
        "n": n, "n_tp": n_tp, "n_fp": n_fp, **c,
        "FPRR": fprr, "TPLR": tplr, "J": j, "J_x100": j * 100 if j is not None else None,
        "precision_keep": _ratio(keep_tp, keep_tp + keep_fp),
        "precision_before": _ratio(n_tp, n),
        "MCC": mcc,
        "review_rate": _ratio(c["TP_r"] + c["FP_r"], n),
        "triage_cost": {str(lam): lam * fn + keep_tp + keep_fp for lam in lambdas},
    }


def brier(rows: list[tuple[float, int]]) -> float | None:
    return sum((p - y) ** 2 for p, y in rows) / len(rows) if rows else None


def ece(rows: list[tuple[float, int]], bins: int = 10) -> float | None:
    if not rows:
        return None
    buckets: list[list[tuple[float, int]]] = [[] for _ in range(bins)]
    for p, y in rows:
        buckets[min(bins - 1, int(p * bins))].append((p, y))
    total = len(rows)
    return sum(len(b) / total * abs(sum(y for _, y in b) / len(b) - sum(p for p, _ in b) / len(b))
               for b in buckets if b)


def _log_binom_pmf(k: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 0.0 if k == 0 else -math.inf
    if p >= 1.0:
        return 0.0 if k == n else -math.inf
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
            + k * math.log(p) + (n - k) * math.log1p(-p))


def binom_cdf(k: int, n: int, p: float) -> float:
    return min(1.0, sum(math.exp(_log_binom_pmf(i, n, p)) for i in range(k + 1)))


def upper_bound(k: int, n: int, alpha: float = 0.05) -> float | None:
    """One-sided Clopper–Pearson upper bound on a proportion (k of n).

    For k = 0 this is 1 - alpha**(1/n) ≈ 3/n (the "rule of three") at alpha = 0.05.
    """
    if n == 0:
        return None
    if k >= n:
        return 1.0
    lo, hi = k / n, 1.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if binom_cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def constrained_fprr(dev: list[tuple[float, int]], test: list[tuple[float, int]],
                     tau: float) -> dict[str, Any]:
    """Pick the dev threshold with max FPRR subject to dev TPLR <= tau; apply it to test.

    Candidate thresholds are midpoints between consecutive distinct dev scores.
    """
    pos = sum(y for _, y in dev)
    neg = len(dev) - pos
    if not pos or not neg:
        return {"tau": tau, "threshold": None, "dev_FPRR": None, "test_FPRR": None,
                "test_TPLR": None, "test_TPLR_upper95": None}
    best_t, best_f = -math.inf, 0.0
    vals = sorted({s for s, _ in dev})
    for t in [(a + b) / 2 for a, b in zip(vals, vals[1:], strict=False)]:
        fn = sum(1 for s, y in dev if y and s < t)
        tn = sum(1 for s, y in dev if not y and s < t)
        if fn / pos <= tau and tn / neg > best_f:
            best_t, best_f = t, tn / neg
    t_pos = sum(y for _, y in test)
    t_neg = len(test) - t_pos
    t_fn = sum(1 for s, y in test if y and s < best_t)
    t_tn = sum(1 for s, y in test if not y and s < best_t)
    return {"tau": tau, "threshold": best_t if math.isfinite(best_t) else None,
            "dev_FPRR": best_f, "test_FPRR": _ratio(t_tn, t_neg),
            "test_TPLR": _ratio(t_fn, t_pos), "test_TPLR_upper95": upper_bound(t_fn, t_pos)}
