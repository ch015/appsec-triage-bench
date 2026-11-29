"""Template-group extraction, group split and near-duplicate check (DESIGN §5.6).

OWASP Benchmark publishes no description of how its test cases were generated
(DESIGN §4.1, 🔶). v0.1 therefore extracts a static signature per test case from
the *sanitised* source with regex lists in ``specs/groups/*.yaml``:
source API, sink API and a set of propagation tags. The group key uses the fields
listed in ``group_by``; the design's fallback (category × sink API) is the default.

Splitting is by group, stratified by category, and deterministic for a seed.
Afterwards a token 5-gram Jaccard check finds near-duplicate files across the
split; groups joined by a pair at or above the threshold are merged and the split
is recomputed, so no such pair crosses dev/test.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from ..sanitize.javalex import tokenize
from ..util import stable_hash_int


@dataclass
class GroupSpec:
    sources: dict[str, str]
    sinks: dict[str, dict[str, str]]
    propagation: dict[str, str]
    group_by: list[str]

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> GroupSpec:
        return cls(d["sources"], d["sinks"], d.get("propagation", {}),
                   d.get("group_by", ["category", "sink"]))


def signature(src: str, category: str, spec: GroupSpec) -> dict[str, Any]:
    source = next((n for n, rx in spec.sources.items() if re.search(rx, src)), "unknown")
    sink = next((n for n, rx in spec.sinks.get(category, {}).items() if re.search(rx, src)),
                "unknown")
    prop = sorted(n for n, rx in spec.propagation.items() if re.search(rx, src))
    return {"category": category, "source": source, "sink": sink, "propagation": prop}


def view_signature(src: str, cwes: list[int], spec: GroupSpec,
                   cwe_to_categories: dict[int, list[str]]) -> dict[str, Any]:
    """Signature shown to triage methods (I-19).

    Unlike ``signature`` it never uses the dataset's category for the case: the sink list
    is chosen from the categories of the CWEs the *tool* reported, and no category is
    returned."""
    cats = sorted({c for cw in cwes for c in cwe_to_categories.get(cw, [])})
    source = next((n for n, rx in spec.sources.items() if re.search(rx, src)), "unknown")
    sink = "unknown"
    for cat in cats:
        hit = next((n for n, rx in spec.sinks.get(cat, {}).items() if re.search(rx, src)), None)
        if hit:
            sink = hit
            break
    prop = sorted(n for n, rx in spec.propagation.items() if re.search(rx, src))
    return {"source": source, "sink": sink, "propagation": prop}


def group_key(sig: dict[str, Any], fields: list[str]) -> str:
    parts = []
    for f in fields:
        v = sig[f]
        parts.append(f"{f}={'+'.join(v) if isinstance(v, list) else v}")
    return "|".join(parts)


def shingles(src: str, k: int = 5) -> set[int]:
    toks = [t.text for t in tokenize(src) if t.kind not in ("ws", "comment")]
    return {stable_hash_int(*toks[i:i + k]) for i in range(max(0, len(toks) - k + 1))}


def jaccard(a: set[int], b: set[int]) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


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


def _need(side: tuple[int, int, int], totals: tuple[int, int, int],
          group: tuple[int, int, int], frac: float) -> float:
    """Deficit of one side towards ``frac`` of (cases, TPs, FPs), weighted by the group."""
    return sum((frac * t - have) / max(t, 1) * g / max(t, 1)
               for have, t, g in zip(side, totals, group, strict=True))


def assign(groups: dict[str, list[str]], case_category: dict[str, str], seed: int,
           dev_fraction: float, labels: dict[str, bool] | None = None) -> dict[str, str]:
    """Group → 'dev'/'test', stratified by each group's majority category.

    With ``labels`` (I-02) groups are placed largest first, each on the side with the
    larger remaining deficit towards its target share of cases, TPs and FPs (weighted by
    the group's own composition), so both the case share and the TP rate stay balanced;
    the seed breaks ties. Without labels, groups are taken in
    seeded hash order and filled up to ``dev_fraction`` (the original v0.1 rule).
    The first two groups of a category always go to different sides.
    """
    by_cat: dict[str, list[str]] = defaultdict(list)
    for g, members in groups.items():
        cats = Counter(case_category[m] for m in members)
        top = sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        by_cat[top].append(g)
    out: dict[str, str] = {}
    for cat in sorted(by_cat):
        if labels is None:
            gs = sorted(by_cat[cat], key=lambda g: (stable_hash_int(seed, g), g))
        else:
            gs = sorted(by_cat[cat], key=lambda g: (-len(groups[g]), stable_hash_int(seed, g), g))
        total = sum(len(groups[g]) for g in gs)
        total_tp = sum(labels[m] for g in gs for m in groups[g]) if labels else 0
        dev_n = dev_tp = test_n = test_tp = 0
        for i, g in enumerate(gs):
            n_g = len(groups[g])
            tp_g = sum(labels[m] for m in groups[g]) if labels else 0
            if i == 0:
                side = "dev"
            elif i == 1:
                side = "test"
            elif labels is None:
                side = "dev" if dev_n < dev_fraction * total else "test"
            else:
                # Remaining deficit of each side towards its target share of cases, TPs
                # and FPs, weighted by what this group contains: a pure-FP group goes to
                # the side that still lacks FPs.
                totals = (total, total_tp, total - total_tp)
                grp = (n_g, tp_g, n_g - tp_g)
                n_dev = _need((dev_n, dev_tp, dev_n - dev_tp), totals, grp, dev_fraction)
                n_test = _need((test_n, test_tp, test_n - test_tp), totals, grp,
                               1 - dev_fraction)
                if abs(n_dev - n_test) < 1e-12:
                    side = "dev" if stable_hash_int(seed, "tie", g) % 2 == 0 else "test"
                else:
                    side = "dev" if n_dev > n_test else "test"
            out[g] = side
            if side == "dev":
                dev_n += n_g
                dev_tp += tp_g
            else:
                test_n += n_g
                test_tp += tp_g
    return out


def nn_label_transfer(sh: dict[str, set[int]], case_category: dict[str, str],
                      labels: dict[str, bool], folds: list[tuple[list[str], list[str]]]
                      ) -> dict[str, Any]:
    """Leakage diagnostic (I-01): label each evaluated case with the label of its most
    similar training case of the same category (token 5-gram Jaccard; ties → smaller
    name) and score that as a triage method. A J well above 0 means code similarity
    alone carries labels across the split."""
    from ..scoring import fp as fpm

    pairs = []
    for train, evaluate in folds:
        by_cat: dict[str, list[str]] = defaultdict(list)
        for t in sorted(train):
            by_cat[case_category[t]].append(t)
        for e in sorted(evaluate):
            cands = by_cat.get(case_category[e], [])
            if not cands:
                continue
            # Highest similarity; on ties the first (smallest) name wins.
            best = cands[0]
            best_s = -1.0
            for t in cands:
                sim = jaccard(sh[e], sh[t])
                if sim > best_s:
                    best, best_s = t, sim
            pairs.append(("TP" if labels[e] else "FP", "keep" if labels[best] else "suppress"))
    m = fpm.metrics(fpm.counts(pairs))
    return {k: m[k] for k in ("n", "n_tp", "n_fp", "FPRR", "TPLR", "J")}


def tp_rates(case_category: dict[str, str], labels: dict[str, bool], side: dict[str, str]
             ) -> tuple[dict[str, Any], float | None]:
    agg: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    for n, cat in case_category.items():
        k = 0 if side[n] == "dev" else 2
        agg[cat][k] += 1
        agg[cat][k + 1] += int(labels[n])
    out = {}
    gaps = []
    for cat in sorted(agg):
        dn, dt, tn, tt = agg[cat]
        d = dt / dn if dn else None
        t = tt / tn if tn else None
        out[cat] = {"dev": d, "test": t, "dev_cases": dn, "test_cases": tn}
        if d is not None and t is not None:
            gaps.append(abs(d - t))
    return out, (max(gaps) if gaps else None)


def split_cases(case_sources: dict[str, str], case_category: dict[str, str], spec: GroupSpec,
                *, seed: int, dev_fraction: float = 0.5, near_dup_threshold: float = 0.9,
                shingle_k: int = 5, labels: dict[str, bool] | None = None,
                nn_dev_to_test: bool = False) -> dict[str, Any]:
    """Split test cases into dev/test by group.

    ``labels`` (the dataset truth, never shown to methods) turns on TP-rate
    stratification and the per-category TP-rate summary. ``nn_dev_to_test`` adds the
    dev→test nearest-neighbour label-transfer J; it reads test labels, so ``atb run``
    leaves it off in the dev phase and reports a within-dev version instead.
    """
    names = sorted(case_sources)
    sigs = {n: signature(case_sources[n], case_category[n], spec) for n in names}
    base_group = {n: group_key(sigs[n], spec.group_by) for n in names}
    sh = {n: shingles(case_sources[n], shingle_k) for n in names}

    # Near-duplicate pairs (same category only; cross-category templates differ in sink).
    by_cat: dict[str, list[str]] = defaultdict(list)
    for n in names:
        by_cat[case_category[n]].append(n)
    max_sim_other_group: dict[str, float] = {}
    near_pairs: list[tuple[str, str, float]] = []
    for cat in sorted(by_cat):
        members = by_cat[cat]
        for i, a in enumerate(members):
            for b in members[i + 1:]:
                if base_group[a] == base_group[b]:
                    continue
                s = jaccard(sh[a], sh[b])
                max_sim_other_group[a] = max(max_sim_other_group.get(a, 0.0), s)
                max_sim_other_group[b] = max(max_sim_other_group.get(b, 0.0), s)
                if s >= near_dup_threshold:
                    near_pairs.append((a, b, s))

    uf = _UF(sorted(set(base_group.values())))
    for a, b, _ in near_pairs:
        uf.union(base_group[a], base_group[b])
    merged_group = {n: uf.find(base_group[n]) for n in names}
    groups: dict[str, list[str]] = defaultdict(list)
    for n in names:
        groups[merged_group[n]].append(n)
    side_of_group = assign(groups, case_category, seed, dev_fraction, labels)
    side = {n: side_of_group[merged_group[n]] for n in names}
    crossing = sum(1 for a, b, _ in near_pairs if side[a] != side[b])

    sims = sorted(max_sim_other_group.values())
    deciles = ([sims[min(len(sims) - 1, int(q * len(sims)))] for q in
                (0.1, 0.25, 0.5, 0.75, 0.9, 0.99)] if sims else [])
    unknown = Counter(f for n in names for f in ("source", "sink") if sigs[n][f] == "unknown")
    extra: dict[str, Any] = {}
    if labels is not None:
        rates, gap = tp_rates(case_category, labels, side)
        extra["tp_rate_by_category"] = rates
        extra["max_tp_rate_gap"] = gap
        extra["stratified_by_label"] = True
        if nn_dev_to_test:
            extra["nn_label_transfer_dev_to_test"] = nn_label_transfer(
                sh, case_category, labels, [([n for n in names if side[n] == "dev"],
                                             [n for n in names if side[n] == "test"])])
    return {
        "cases": {n: {"group": merged_group[n], "base_group": base_group[n], "split": side[n],
                      "signature": sigs[n]} for n in names},
        "summary": {
            "seed": seed, "dev_fraction": dev_fraction, "group_by": spec.group_by,
            "near_dup_threshold": near_dup_threshold, "shingle_k": shingle_k,
            "base_groups": len(set(base_group.values())),
            "groups_after_merge": len(groups),
            "near_dup_pairs": len(near_pairs),
            "near_dup_pairs_crossing_split": crossing,
            "max_similarity_to_other_group_quantiles": dict(zip(
                ("p10", "p25", "p50", "p75", "p90", "p99"), deciles, strict=False)),
            "unknown_signature_fields": dict(sorted(unknown.items())),
            "cases": {s: sum(1 for n in names if side[n] == s) for s in ("dev", "test")},
            "groups": {s: sum(1 for g in groups if side_of_group[g] == s)
                       for s in ("dev", "test")},
            **extra,
        },
    }
