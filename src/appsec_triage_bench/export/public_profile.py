"""SARIF public profile (DESIGN §4.5-4) and source-residue check.

Removes everything that can carry source text or local environment details,
keeps tool/rule metadata, relative URIs, line/column numbers and fingerprints.
Then checks that no token n-gram of the scanned sources survives in the output.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from ..sanitize.javalex import tokenize
from ..util import read_yaml

DEFAULT_PROFILE = Path(__file__).resolve().parents[3] / "specs" / "sarif" / "public-profile.yaml"


def _strip_region(region: dict | None) -> None:
    if isinstance(region, dict):
        region.pop("snippet", None)
        region.pop("message", None)


def _strip_physical(phys: dict | None) -> None:
    if not isinstance(phys, dict):
        return
    _strip_region(phys.get("region"))
    phys.pop("contextRegion", None)


def _strip_location(loc: dict | None) -> None:
    if not isinstance(loc, dict):
        return
    loc.pop("message", None)
    _strip_physical(loc.get("physicalLocation"))


def to_public(doc: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    drop_inv = set(profile["invocation_fields_removed"])
    for run in out.get("runs", []):
        for art in run.get("artifacts", []) or []:
            art.pop("contents", None)
        for inv in run.get("invocations", []) or []:
            for key in drop_inv:
                inv.pop(key, None)
        run.pop("originalUriBaseIds", None)  # may hold absolute local paths
        for res in run.get("results", []) or []:
            msg = res.get("message") or {}
            rule = res.get("ruleId") or (res.get("rule") or {}).get("id") or "unknown-rule"
            if "id" in msg:
                res["message"] = {"id": msg["id"]}  # template ID only, no arguments
            else:
                res["message"] = {"text": profile["message_placeholder"].format(rule_id=rule)}
            for loc in res.get("locations", []) or []:
                _strip_location(loc)
            for loc in res.get("relatedLocations", []) or []:
                _strip_location(loc)
            for flow in res.get("codeFlows", []) or []:
                flow.pop("message", None)
                for tf in flow.get("threadFlows", []) or []:
                    tf.pop("message", None)
                    for tfl in tf.get("locations", []) or []:
                        _strip_location(tfl.get("location"))
            res.pop("attachments", None)
            res.pop("fixes", None)
            res.pop("stacks", None)
    return out


def load_profile(path: str | Path | None = None) -> dict[str, Any]:
    return read_yaml(path or DEFAULT_PROFILE)


def _strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v)]
    return []


def _ngrams(text: str, n: int) -> set[tuple[str, ...]]:
    toks = [t.text for t in tokenize(text) if t.kind not in ("ws", "comment")]
    # Grams made only of punctuation are not evidence of copied code.
    return {g for g in (tuple(toks[i:i + n]) for i in range(len(toks) - n + 1))
            if sum(1 for t in g if t[:1].isalnum() or t[:1] in "\"'_$") >= n // 2}


def residue(doc: dict[str, Any], sources: list[str], n: int) -> dict[str, Any]:
    """Count source token n-grams that also appear in any string of the SARIF log."""
    src_grams: set[tuple[str, ...]] = set()
    for s in sources:
        src_grams |= _ngrams(s, n)
    hits: set[tuple[str, ...]] = set()
    for s in _strings(doc):
        hits |= _ngrams(s, n) & src_grams
    return {"ngram": n, "hits": len(hits), "examples": [" ".join(g) for g in sorted(hits)[:5]]}
