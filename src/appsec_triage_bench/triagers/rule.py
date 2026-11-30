"""v0.1 rule and statistical baselines for T3 false-positive judgement (DESIGN §7.2).

Every method sees only Findings plus a label-free code view (the sanitised file
and its static signature). Training/threshold selection uses dev labels only.

* ``fp-keep-all``    lower bound, keeps everything.
* ``fp-tool-level``  tool ``level`` (error > warning > note > none) with a dev-chosen cut.
* ``fp-rule-prior``  per (tool, rule) dev precision, Beta-smoothed toward the dev mean → p_tp.
* ``fp-feat-lr``     L2 logistic regression on rule/CWE/level/signature/call-name features.

Thresholds maximise Youden J on dev (ties → the lower threshold, which keeps more).
No feature encodes label ratios of the file or project (the leakage Kang et al. report).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

from ..model import Finding

LEVEL_SCORE = {"none": 0.0, "note": 1.0, "warning": 2.0, "error": 3.0}


@dataclass
class CodeView:
    """What a method may read about a finding's test case (never its label or name)."""

    source: str | None
    signature: dict[str, Any] | None


@dataclass
class Example:
    finding: Finding
    view: CodeView
    y: int | None = None  # 1 = TP, 0 = FP; only set for dev rows


def candidate_thresholds(scores: list[float]) -> list[float]:
    """Midpoints between consecutive distinct scores (suppress if score < t)."""
    vals = sorted(set(scores))
    return [(a + b) / 2 for a, b in zip(vals, vals[1:], strict=False)]


def choose_threshold(scores: list[float], ys: list[int]) -> float:
    """Threshold t (suppress if score < t) maximising J = FPRR - TPLR on dev."""
    pos = sum(ys)
    neg = len(ys) - pos
    if pos == 0 or neg == 0:
        return -math.inf
    cands = candidate_thresholds(scores)
    best_t, best_j = -math.inf, 0.0  # t = -inf (keep all) has J = 0
    pairs = sorted(zip(scores, ys, strict=True))
    i, tn, fn = 0, 0, 0
    for t in cands:
        while i < len(pairs) and pairs[i][0] < t:
            if pairs[i][1]:
                fn += 1
            else:
                tn += 1
            i += 1
        j = tn / neg - fn / pos
        if j > best_j + 1e-12:
            best_t, best_j = t, j
    return best_t


class Method:
    id = "base"
    outputs_probability = False

    def fit(self, dev: list[Example]) -> None:  # noqa: B027 - optional hook
        pass

    def score(self, ex: Example) -> float | None:
        raise NotImplementedError

    def p_tp(self, ex: Example) -> float | None:
        return None

    def params(self) -> dict[str, Any]:
        return {}

    threshold: float = -math.inf

    def decide(self, ex: Example) -> dict[str, Any]:
        s = self.score(ex)
        decision = "keep" if s is None or s >= self.threshold else "suppress"
        return {"finding_id": ex.finding.finding_id, "decision": decision,
                "p_tp": self.p_tp(ex), "score": s}


class KeepAll(Method):
    id = "fp-keep-all"

    def score(self, ex: Example) -> float | None:
        return None


class ToolLevel(Method):
    id = "fp-tool-level"

    def score(self, ex: Example) -> float:
        return LEVEL_SCORE[ex.finding.level]

    def fit(self, dev: list[Example]) -> None:
        self.threshold = choose_threshold([self.score(e) for e in dev], [e.y for e in dev])

    def params(self) -> dict[str, Any]:
        return {"threshold_level_score": self.threshold if math.isfinite(self.threshold)
                else None}


class RulePrior(Method):
    id = "fp-rule-prior"
    outputs_probability = True

    def __init__(self, prior_strength: float = 2.0):
        self.a = prior_strength
        self.mean = 0.5
        self.table: dict[tuple[str, str | None], tuple[int, int]] = {}

    def fit(self, dev: list[Example]) -> None:
        counts: dict[tuple[str, str | None], list[int]] = {}
        for e in dev:
            c = counts.setdefault((e.finding.tool, e.finding.rule_id), [0, 0])
            c[0] += e.y
            c[1] += 1
        self.mean = (sum(e.y for e in dev) / len(dev)) if dev else 0.5
        self.table = {k: (v[0], v[1]) for k, v in counts.items()}
        self.threshold = choose_threshold([self.score(e) for e in dev], [e.y for e in dev])

    def p_tp(self, ex: Example) -> float:
        tp, n = self.table.get((ex.finding.tool, ex.finding.rule_id), (0, 0))
        return (tp + self.a * self.mean) / (n + self.a)

    score = p_tp

    def params(self) -> dict[str, Any]:
        return {"prior_strength": self.a, "dev_mean": self.mean, "rules_seen": len(self.table),
                "threshold": self.threshold if math.isfinite(self.threshold) else None}


_CALL = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
_JAVA_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "new", "super", "this",
                  "synchronized", "throw"}


def features(ex: Example, max_calls: int | None = None) -> list[str]:
    f = ex.finding
    feats = [f"rule={f.tool}/{f.rule_id}", f"level={f.level}"]
    feats += [f"cwe={c}" for c in f.cwe]
    sig = ex.view.signature or {}
    for key in ("source", "sink"):
        if key in sig:
            feats.append(f"{key}={sig[key]}")
    feats += [f"prop={p}" for p in sig.get("propagation", [])]
    if ex.view.source:
        calls = sorted({m.group(1) for m in _CALL.finditer(ex.view.source)} - _JAVA_KEYWORDS)
        feats += [f"call={c}" for c in calls]
        lines = ex.view.source.count("\n") + 1
        feats.append(f"lines_bin={min(6, int(math.log2(max(lines, 1))))}")
    feats.append(f"flow_bin={min(4, f.flow_length)}")
    return feats


class FeatureLR(Method):
    """Deterministic batch-gradient L2 logistic regression (pure Python, no BLAS)."""

    id = "fp-feat-lr"
    outputs_probability = True

    def __init__(self, l2: float = 1.0, iterations: int = 300, learning_rate: float = 0.5,
                 min_feature_count: int = 2):
        self.l2, self.iterations, self.lr = l2, iterations, learning_rate
        self.min_count = min_feature_count
        self.index: dict[str, int] = {}
        self.w: list[float] = []
        self.b = 0.0

    def _x(self, ex: Example) -> list[int]:
        return sorted({self.index[k] for k in features(ex) if k in self.index})

    def fit(self, dev: list[Example]) -> None:
        counts = Counter(k for e in dev for k in set(features(e)))
        vocab = sorted(k for k, c in counts.items() if c >= self.min_count)
        self.index = {k: i for i, k in enumerate(vocab)}
        xs = [self._x(e) for e in dev]
        ys = [e.y for e in dev]
        n = len(dev)
        self.w = [0.0] * len(vocab)
        self.b = 0.0
        if n == 0:
            return
        for _ in range(self.iterations):
            gw = [0.0] * len(vocab)
            gb = 0.0
            for x, y in zip(xs, ys, strict=True):
                z = self.b + sum(self.w[i] for i in x)
                p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))
                d = p - y
                gb += d
                for i in x:
                    gw[i] += d
            for i in range(len(vocab)):
                self.w[i] -= self.lr * (gw[i] / n + self.l2 * self.w[i] / n)
            self.b -= self.lr * gb / n
        self.threshold = choose_threshold([self.score(e) for e in dev], ys)

    def p_tp(self, ex: Example) -> float:
        z = self.b + sum(self.w[i] for i in self._x(ex))
        return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))

    score = p_tp

    def params(self) -> dict[str, Any]:
        top = sorted(self.index, key=lambda k: (-abs(self.w[self.index[k]]), k))[:10]
        return {"l2": self.l2, "iterations": self.iterations, "learning_rate": self.lr,
                "min_feature_count": self.min_count, "features": len(self.index),
                "threshold": self.threshold if math.isfinite(self.threshold) else None,
                "top_weights": {k: self.w[self.index[k]] for k in top}}


REGISTRY: dict[str, type[Method]] = {
    m.id: m for m in (KeepAll, ToolLevel, RulePrior, FeatureLR)
}


def registry() -> dict[str, type[Method]]:
    from .llm import LLMZeroShot  # imported lazily: rule baselines need no LLM code

    return {**REGISTRY, LLMZeroShot.id: LLMZeroShot}


def make(method_id: str, params: dict[str, Any] | None = None) -> Method:
    reg = registry()
    if method_id not in reg:
        raise KeyError(f"unknown method {method_id!r}; available: {sorted(reg)}")
    return reg[method_id](**(params or {}))

