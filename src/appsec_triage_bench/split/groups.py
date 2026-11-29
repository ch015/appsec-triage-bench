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


def assign(groups: dict[str, list[str]], case_category: dict[str, str], seed: int,
           dev_fraction: float) -> dict[str, str]:
    """Group → 'dev'/'test', stratified by each group's majority category."""
    by_cat: dict[str, list[str]] = defaultdict(list)
    for g, members in groups.items():
        cats = Counter(case_category[m] for m in members)
        top = sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        by_cat[top].append(g)
    out: dict[str, str] = {}
    for cat in sorted(by_cat):
        gs = sorted(by_cat[cat], key=lambda g: (stable_hash_int(seed, g), g))
        total = sum(len(groups[g]) for g in gs)
        dev_n = 0
        for i, g in enumerate(gs):
            # Alternate the first two so each category gets at least one group per side
            # when it has two or more groups.
            if i == 0:
                side = "dev"
            elif i == 1:
                side = "test"
            else:
                side = "dev" if dev_n < dev_fraction * total else "test"
            out[g] = side
            if side == "dev":
                dev_n += len(groups[g])
    return out


def split_cases(case_sources: dict[str, str], case_category: dict[str, str], spec: GroupSpec,
                *, seed: int, dev_fraction: float = 0.5, near_dup_threshold: float = 0.9,
                shingle_k: int = 5) -> dict[str, Any]:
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
    side_of_group = assign(groups, case_category, seed, dev_fraction)
    side = {n: side_of_group[merged_group[n]] for n in names}
    crossing = sum(1 for a, b, _ in near_pairs if side[a] != side[b])

    sims = sorted(max_sim_other_group.values())
    deciles = ([sims[min(len(sims) - 1, int(q * len(sims)))] for q in
                (0.1, 0.25, 0.5, 0.75, 0.9, 0.99)] if sims else [])
    unknown = Counter(f for n in names for f in ("source", "sink") if sigs[n][f] == "unknown")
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
        },
    }
