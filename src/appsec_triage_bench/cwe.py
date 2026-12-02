"""CWE normalisation (DESIGN §5.4).

Two things live here:

* ``CweGraph``: the ChildOf hierarchy of one pinned CWE release (view 1000,
  Research Concepts), read from MITRE's XML. "Same category" means one CWE is an
  ancestor/descendant of the other within ``max_distance`` ChildOf steps.
* ``CategoryMap``: the per-dataset table of which CWEs a finding may carry to
  count as reporting a test case's category.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from .util import read_yaml


class CweGraph:
    def __init__(self, parents: dict[int, set[int]], version: str | None = None):
        self.parents = parents
        self.version = version

    @classmethod
    def from_edges(cls, edges: list[tuple[int, int]], version: str | None = None) -> CweGraph:
        parents: dict[int, set[int]] = {}
        for child, parent in edges:
            parents.setdefault(child, set()).add(parent)
        return cls(parents, version)

    @classmethod
    def from_xml(cls, path: str | Path, view_id: str = "1000") -> CweGraph:
        parents: dict[int, set[int]] = {}
        version = None
        current: int | None = None
        for event, elem in ET.iterparse(str(path), events=("start", "end")):
            tag = elem.tag.rsplit("}", 1)[-1]
            if event == "start" and tag == "Weakness_Catalog":
                version = elem.get("Version")
            elif event == "start" and tag == "Weakness":
                current = int(elem.get("ID"))
            elif event == "end" and tag == "Related_Weakness" and current is not None:
                if elem.get("Nature") == "ChildOf" and elem.get("View_ID") == view_id:
                    parents.setdefault(current, set()).add(int(elem.get("CWE_ID")))
            elif event == "end" and tag == "Weakness":
                current = None
                elem.clear()
        return cls(parents, version)

    def _up_distance(self, start: int, target: int, limit: int) -> int | None:
        seen = {start}
        queue = deque([(start, 0)])
        while queue:
            node, d = queue.popleft()
            if node == target:
                return d
            if d == limit:
                continue
            for p in sorted(self.parents.get(node, ())):
                if p not in seen:
                    seen.add(p)
                    queue.append((p, d + 1))
        return None

    def distance(self, a: int, b: int, limit: int = 2) -> int | None:
        """ChildOf steps between a and b if one is an ancestor of the other, else None."""
        d1 = self._up_distance(a, b, limit)
        d2 = self._up_distance(b, a, limit)
        options = [d for d in (d1, d2) if d is not None]
        return min(options) if options else None

    def same_category(self, a: int, b: int, max_distance: int = 2) -> bool:
        return self.distance(a, b, max_distance) is not None


@dataclass(frozen=True)
class Category:
    name: str
    cwe: int
    accept: tuple[int, ...]


class CategoryMap:
    """Per-dataset category → accepted CWE table (``specs/cwe/<dataset>.yaml``)."""

    def __init__(self, categories: dict[str, Category], mode: str = "exact",
                 max_distance: int = 2,
                 tool_rule_cwe: dict[tuple[str, str], list[int]] | None = None):
        if mode not in ("exact", "same-category"):
            raise ValueError(f"unknown CWE match mode {mode!r}")
        self.categories = categories
        self.mode = mode
        self.max_distance = max_distance
        self.tool_rule_cwe = tool_rule_cwe or {}

    @classmethod
    def load(cls, path: str | Path) -> CategoryMap:
        spec = read_yaml(path)
        cats = {}
        for name, entry in spec["categories"].items():
            accept = tuple(sorted(set(entry.get("accept", [])) | {entry["cwe"]}))
            cats[name] = Category(name, int(entry["cwe"]), accept)
        trc = {(str(tool).lower(), str(rule)): [int(c) for c in cwes]
               for tool, rules in (spec.get("tool_rule_cwe") or {}).items()
               for rule, cwes in rules.items()}
        return cls(cats, spec.get("match", "exact"), int(spec.get("max_distance", 2)), trc)

    def remap(self, tool: str, rule_id: str | None, cwes: list[int]) -> list[int]:
        """CWE of a result after the map's per-tool rule table (``tool_rule_cwe``)."""
        return self.tool_rule_cwe.get((tool.lower(), str(rule_id)), cwes)

    def matches(self, category: str, finding_cwes: list[int],
                graph: CweGraph | None = None) -> bool:
        cat = self.categories.get(category)
        if cat is None:
            raise KeyError(f"category {category!r} missing from CWE map")
        if any(c in cat.accept for c in finding_cwes):
            return True
        if self.mode == "same-category":
            if graph is None:
                raise ValueError("same-category matching needs a CweGraph (fetch the CWE XML)")
            return any(graph.same_category(c, cat.cwe, self.max_distance) for c in finding_cwes)
        return False
