import math

import pytest

from appsec_triage_bench.model import Finding, schema_errors
from appsec_triage_bench.triagers.rule import CodeView, Example, choose_threshold, make


def ex(rule, level, y, src="x = a(b);"):
    f = Finding(finding_id=f"F{rule}{level}{y}", tool="t", tool_version="1", run_index=0,
                result_index=0, tier="public", rule_id=rule, rule_name=None, cwe=[89],
                kind="fail", level=level, level_source="result", rank=-1.0, uri="u",
                uri_base_id=None, start_line=1, end_line=1, start_col=None,
                snippet_sha256=None, logical_location=None, flow_length=0, message=None)
    return Example(f, CodeView(src, {"source": "s", "sink": "k", "propagation": []}), y)


def test_choose_threshold_maximises_j():
    assert choose_threshold([0.1, 0.2, 0.8, 0.9], [0, 0, 1, 1]) == pytest.approx(0.5)
    assert choose_threshold([0.5, 0.5], [1, 0]) == -math.inf     # no cut helps
    assert choose_threshold([0.1, 0.9], [1, 1]) == -math.inf     # single class


def test_keep_all_and_unknown_method():
    m = make("fp-keep-all")
    d = m.decide(ex("A", "note", 1))
    assert d["decision"] == "keep" and d["p_tp"] is None
    assert schema_errors(d, "decision.schema.json") == []
    with pytest.raises(KeyError):
        make("fp-does-not-exist")


def test_tool_level_learns_cut():
    dev = [ex("A", "error", 1), ex("A", "error", 1), ex("B", "note", 0), ex("B", "note", 0)]
    m = make("fp-tool-level")
    m.fit(dev)
    assert m.decide(ex("C", "note", None))["decision"] == "suppress"
    assert m.decide(ex("C", "warning", None))["decision"] == "keep"


def test_rule_prior_smoothing():
    dev = [ex("A", "warning", 1)] * 3 + [ex("B", "warning", 0)] * 3
    m = make("fp-rule-prior", {"prior_strength": 2.0})
    m.fit(dev)
    # (3 + 2*0.5) / (3 + 2) = 0.8 ; unseen rule → dev mean 0.5
    assert m.p_tp(ex("A", "note", None)) == pytest.approx(0.8)
    assert m.p_tp(ex("Z", "note", None)) == pytest.approx(0.5)
    assert m.decide(ex("B", "note", None))["decision"] == "suppress"


def test_feature_lr_is_deterministic_and_learns():
    dev = ([ex("A", "warning", 1, "q(v);")] * 4 + [ex("A", "warning", 0, "q(cleanse(v));")] * 4)
    m1, m2 = make("fp-feat-lr"), make("fp-feat-lr")
    m1.fit(dev)
    m2.fit(dev)
    assert m1.w == m2.w and m1.b == m2.b
    assert m1.p_tp(ex("A", "warning", None, "q(v);")) > 0.5 > m1.p_tp(
        ex("A", "warning", None, "q(cleanse(v));"))
