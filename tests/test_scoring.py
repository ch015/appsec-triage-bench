import pytest

from appsec_triage_bench.scoring import fp, stats


def test_metrics_by_hand():
    c = fp.counts([("TP", "keep")] * 8 + [("TP", "review")] + [("TP", "suppress")] +
                  [("FP", "keep")] * 4 + [("FP", "suppress")] * 6)
    m = fp.metrics(c)
    assert (m["n_tp"], m["n_fp"]) == (10, 10)
    assert m["FPRR"] == pytest.approx(0.6) and m["TPLR"] == pytest.approx(0.1)
    assert m["J"] == pytest.approx(0.5) and m["J_x100"] == pytest.approx(50.0)
    assert m["precision_keep"] == pytest.approx(9 / 13)
    assert m["review_rate"] == pytest.approx(1 / 20)
    assert m["MCC"] == pytest.approx((9 * 6 - 4 * 1) / ((13 * 10 * 10 * 7) ** 0.5))
    assert m["triage_cost"]["100"] == 100 * 1 + 13


def test_undefined_is_none_not_zero():
    m = fp.metrics(fp.counts([("TP", "keep")] * 3))
    assert m["FPRR"] is None and m["J"] is None and m["MCC"] is None
    assert fp.brier([]) is None and fp.ece([]) is None


def test_brier_and_ece():
    rows = [(0.9, 1), (0.8, 1), (0.2, 0), (0.15, 1)]
    assert fp.brier(rows) == pytest.approx((0.01 + 0.04 + 0.04 + 0.7225) / 4)
    # bins: [0.1,0.2): (0.15,1) ; [0.2,0.3): (0.2,0) ; [0.8,0.9): (0.8,1) ; [0.9,1]: (0.9,1)
    assert fp.ece(rows) == pytest.approx((0.85 + 0.2 + 0.2 + 0.1) / 4)


def test_upper_bound_rule_of_three():
    assert fp.upper_bound(0, 300) == pytest.approx(1 - 0.05 ** (1 / 300), rel=1e-6)
    assert fp.upper_bound(0, 300) <= 0.01
    # Exact bound: n >= ln(0.05)/ln(0.95) = 58.4 → 59 TPs for tau = 0.05 (3/n says 60).
    assert fp.upper_bound(0, 58) > 0.05 >= fp.upper_bound(0, 59)
    assert fp.upper_bound(0, 298) > 0.01 >= fp.upper_bound(0, 299)
    assert fp.upper_bound(5, 5) == 1.0 and fp.upper_bound(0, 0) is None


def test_constrained_fprr_uses_dev_threshold():
    dev = [(0.9, 1), (0.8, 1), (0.7, 1), (0.3, 0), (0.2, 0), (0.75, 0)]
    test = [(0.9, 1), (0.25, 1), (0.1, 0), (0.6, 0)]
    r = fp.constrained_fprr(dev, test, tau=0.0)
    assert r["threshold"] == pytest.approx(0.5) and r["dev_FPRR"] == pytest.approx(2 / 3)
    assert r["test_TPLR"] == 0.5 and r["test_FPRR"] == 0.5


def cluster_counts():
    a = [fp.counts([("TP", "keep"), ("FP", "suppress")]) for _ in range(20)] + \
        [fp.counts([("TP", "suppress"), ("FP", "keep")]) for _ in range(5)]
    b = [fp.counts([("TP", "keep"), ("FP", "keep")]) for _ in range(25)]
    return a, b


def test_bootstrap_deterministic_and_flags_small_k():
    a, _ = cluster_counts()
    fn = stats.metric_fn("J")
    r1 = stats.bootstrap_ci(a, fn, iterations=500, seed=3)
    assert r1 == stats.bootstrap_ci(a, fn, iterations=500, seed=3)
    assert r1["unstable"] is True and r1["lo"] <= 0.6 <= r1["hi"]


def test_paired_tests():
    a, b = cluster_counts()
    fn = stats.metric_fn("J")
    d = stats.paired_bootstrap_diff(a, b, fn, iterations=500, seed=1)
    assert d["diff"] == pytest.approx(0.6) and d["lo"] > 0
    p = stats.paired_permutation(a, b, fn, iterations=500, seed=1)
    assert p["p_value"] < 0.01
    same = stats.paired_permutation(b, b, fn, iterations=200, seed=1)
    assert same["p_value"] == 1.0


def test_holm():
    adj = stats.holm({"a": 0.01, "b": 0.04, "c": 0.03, "d": None})
    assert adj == {"a": 0.03, "b": 0.06, "c": 0.06, "d": None}
