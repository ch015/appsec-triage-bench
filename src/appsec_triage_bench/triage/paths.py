"""Turn SARIF artifact URIs into repository-relative paths, and read source lines.

Tools write locations in different ways: relative to the scan root (Semgrep, Bandit,
gosec, Trivy), relative to ``%SRCROOT%`` (CodeQL), absolute ``file://`` URIs, container
paths (``/src/...``) or package-relative paths (SpotBugs: ``org/x/Y.java``). The resolver
tries, in order: ``originalUriBaseIds``; stripping the user's ``--strip-prefix`` values and
the repository path; the path as given; a unique suffix match among the repository's files.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections import defaultdict
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlparse

_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
              ".tox", ".mypy_cache", ".pytest_cache", "target", "build", "dist", ".gradle"}
_MAX_LINE = 400


def _from_uri(uri: str) -> tuple[str, bool]:
    """(path, absolute?) from a SARIF uri."""
    # "file:///x", and also "file:/x" (SpotBugs writes the single-slash form)
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]+:/", uri):
        p = urlparse(uri)
        if p.scheme != "file":
            return uri, False
        path = unquote(p.path)
        if re.match(r"^/[A-Za-z]:/", path):  # file:///C:/...
            path = path[1:]
        return path, True
    path = unquote(uri)
    return path, path.startswith("/") or bool(re.match(r"^[A-Za-z]:[/\\]", path))


class Resolver:
    def __init__(self, repo: str | None, strip_prefixes: list[str] | None = None):
        self.repo = Path(repo).resolve() if repo else None
        if self.repo is not None and not self.repo.is_dir():
            raise ValueError(f"--repo {repo}: not a directory")
        prefixes = [p.rstrip("/") + "/" for p in (strip_prefixes or []) if p.strip("/")]
        if self.repo is not None:
            prefixes.append(self.repo.as_posix().rstrip("/") + "/")
        self.prefixes = sorted(set(prefixes), key=len, reverse=True)
        self._suffix: dict[str, list[str]] | None = None
        self._lines: dict[str, list[str] | None] = {}

    # ------------------------------------------------------------ files in the repo
    def _index(self) -> dict[str, list[str]]:
        if self._suffix is None:
            idx: dict[str, list[str]] = defaultdict(list)
            if self.repo is not None:
                for root, dirs, files in os.walk(self.repo):
                    dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
                    for f in files:
                        rel = (Path(root) / f).relative_to(self.repo).as_posix()
                        idx[f].append(rel)
            self._suffix = idx
        return self._suffix

    def _exists(self, rel: str) -> bool:
        return self.repo is not None and (self.repo / rel).is_file()

    def __call__(self, raw_uri: str, base_id: str | None, run: dict) -> tuple[str, str]:
        uri = str(raw_uri)
        bases = run.get("originalUriBaseIds") or {}
        seen = set()
        while base_id and base_id in bases and base_id not in seen:
            seen.add(base_id)
            b = bases[base_id] or {}
            if b.get("uri"):
                uri = str(b["uri"]).rstrip("/") + "/" + uri.lstrip("/")
            base_id = b.get("uriBaseId")
        path, absolute = _from_uri(uri)
        path = path.replace("\\", "/")
        if absolute:
            for pre in self.prefixes:
                if path.startswith(pre):
                    path, absolute = path[len(pre):], False
                    break
        if absolute:
            if self.repo is None:
                return path, "absolute"
            found, status = self._suffix_match(path)
            return (found, status) if status == "suffix" else (path, "absolute")
        path = posixpath.normpath(path)
        if path == ".." or path.startswith("../"):
            return path, "outside"
        if self.repo is None:
            return path, "no-repo"
        if self._exists(path):
            return path, "ok"
        return self._suffix_match(path)

    def _suffix_match(self, path: str) -> tuple[str, str]:
        name = PurePosixPath(path).name
        tail = path.lstrip("/")
        cands = [c for c in self._index().get(name, [])
                 if c == tail or c.endswith("/" + tail)]
        if len(cands) == 1:
            return cands[0], "suffix"
        if not cands:
            # last resort: the longest common tail (e.g. /src/a/b.py vs repo a/b.py)
            parts = tail.split("/")
            for k in range(1, len(parts)):
                sub = "/".join(parts[k:])
                cands = [c for c in self._index().get(name, [])
                         if c == sub or c.endswith("/" + sub)]
                if len(cands) == 1:
                    return cands[0], "suffix"
                if len(cands) > 1:
                    break
        return path, "missing"

    # ------------------------------------------------------------ source lines
    def lines(self, rel: str | None) -> list[str] | None:
        if rel is None or self.repo is None:
            return None
        if rel not in self._lines:
            p = self.repo / rel
            try:
                # resolve() keeps a malicious "../../x" in a SARIF from reading outside
                # the repository.
                if not p.resolve().is_relative_to(self.repo):
                    self._lines[rel] = None
                else:
                    self._lines[rel] = p.read_text(encoding="utf-8",
                                                   errors="replace").splitlines()
            except OSError:
                self._lines[rel] = None
        return self._lines[rel]

    def line(self, rel: str | None, n: int | None) -> str | None:
        lines = self.lines(rel)
        if lines is None or n is None or not 1 <= n <= len(lines):
            return None
        return lines[n - 1][:_MAX_LINE]
