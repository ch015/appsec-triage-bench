"""SARIF public profile (DESIGN §4.5-4) and source-residue check.

Removes everything that can carry source text or local environment details, keeps
tool/rule metadata, relative URIs, line/column numbers and fingerprints. Field lists
come from ``specs/sarif/public-profile.yaml`` (and a test pins the required ones).

URIs (I-04): every ``"uri"`` that is absolute (a scheme such as ``file:``, or a path
starting with ``/`` or a drive letter) is rewritten relative to the matching
``originalUriBaseIds`` entry. If no base matches, the export fails instead of
publishing the path. Afterwards the whole output is scanned for absolute paths.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

from ..sanitize.javalex import tokenize
from ..util import read_yaml

DEFAULT_PROFILE = Path(__file__).resolve().parents[3] / "specs" / "sarif" / "public-profile.yaml"

_ABS_URI = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:|/|\\\\)")
_ABS_IN_TEXT = re.compile(r"file:/|(?<![\w.])/(?:home|Users|root|tmp|private|var|srv|opt)/"
                          r"|\b[A-Za-z]:\\\\")


class PublicProfileError(ValueError):
    pass


def _bases(run: dict) -> list[tuple[str, str]]:
    """(base id, absolute prefix) pairs, longest prefix first."""
    out = []
    for key, entry in (run.get("originalUriBaseIds") or {}).items():
        uri = (entry or {}).get("uri")
        if isinstance(uri, str) and _ABS_URI.match(uri):
            out.append((key, uri if uri.endswith("/") else uri + "/"))
    return sorted(out, key=lambda kv: -len(kv[1]))


def _relativise(obj: Any, bases: list[tuple[str, str]]) -> None:
    if isinstance(obj, dict):
        for k, v in list(obj.items()):
            if k == "uri" and isinstance(v, str) and _ABS_URI.match(v):
                for base_id, prefix in bases:
                    if v.startswith(prefix):
                        obj["uri"] = v[len(prefix):]
                        obj["uriBaseId"] = base_id
                        break
                else:
                    raise PublicProfileError(
                        f"absolute URI cannot be made relative (no matching "
                        f"originalUriBaseIds entry): {v[:12]}…")
            else:
                _relativise(v, bases)
    elif isinstance(obj, list):
        for v in obj:
            _relativise(v, bases)


def _strip_location(loc: Any, profile: dict[str, Any]) -> None:
    if not isinstance(loc, dict):
        return
    for key in profile["location_fields_removed"]:
        loc.pop(key, None)
    phys = loc.get("physicalLocation")
    if isinstance(phys, dict):
        for key in profile["physical_location_fields_removed"]:
            phys.pop(key, None)
        region = phys.get("region")
        if isinstance(region, dict):
            for key in profile["region_fields_removed"]:
                region.pop(key, None)


def _strip_thread_flow_location(tfl: Any, profile: dict[str, Any]) -> None:
    if not isinstance(tfl, dict):
        return
    for key in profile["thread_flow_location_fields_removed"]:
        tfl.pop(key, None)
    _strip_location(tfl.get("location"), profile)


def to_public(doc: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    for run in out.get("runs", []):
        bases = _bases(run)
        for key in profile["run_fields_removed"]:
            run.pop(key, None)
        for art in run.get("artifacts", []) or []:
            for key in profile["artifact_fields_removed"]:
                art.pop(key, None)
        for inv in run.get("invocations", []) or []:
            for key in profile["invocation_fields_removed"]:
                inv.pop(key, None)
        for res in run.get("results", []) or []:
            msg = res.get("message") or {}
            rule = res.get("ruleId") or (res.get("rule") or {}).get("id") or "unknown-rule"
            if "id" in msg:
                res["message"] = {"id": msg["id"]}  # template ID only, no arguments
            else:
                res["message"] = {"text": profile["message_placeholder"].format(rule_id=rule)}
            for key in profile["result_fields_removed"]:
                res.pop(key, None)
            for loc in res.get("locations", []) or []:
                _strip_location(loc, profile)
            for loc in res.get("relatedLocations", []) or []:
                _strip_location(loc, profile)
            for flow in res.get("codeFlows", []) or []:
                flow.pop("message", None)
                for tf in flow.get("threadFlows", []) or []:
                    for key in profile["thread_flow_fields_removed"]:
                        tf.pop(key, None)
                    for tfl in tf.get("locations", []) or []:
                        _strip_thread_flow_location(tfl, profile)
        # Relativise what is left (removed fields are gone, so they cannot fail the export).
        _relativise(run, bases)
    leftovers = [s for s in _strings(out) if _ABS_IN_TEXT.search(s)]
    if leftovers:
        raise PublicProfileError(f"{len(leftovers)} strings still look like absolute paths")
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
    return {"ngram": n, "hits": len(hits), "source_files": len(sources),
            "examples": [" ".join(g) for g in sorted(hits)[:5]]}
