"""Download pinned third-party data and verify it (DESIGN §9.1).

A dataset spec (``specs/datasets/*.yaml``) names a URL pinned to a commit or
release, plus SHA-256 values. Verification is file-level and tree-level, so it
does not depend on how a forge compresses its source archives. The archive's own
hash is checked too; a mismatch there is reported but tolerated only with
``allow_archive_drift`` and only if every file/tree hash still matches.

Nothing fetched here is committed: ``data/`` is git-ignored.
"""

from __future__ import annotations

import shutil
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..util import read_yaml, sha256_file, tree_sha256

USER_AGENT = "appsec-triage-bench-fetch/0.1"
TIMEOUT_S = 60


class VerificationError(RuntimeError):
    pass


@dataclass
class FetchReport:
    name: str
    root: str
    archive_sha256: str | None = None
    archive_sha256_expected: str | None = None
    archive_drift: bool = False
    verified: dict[str, Any] = field(default_factory=dict)


def load_spec(path: str | Path) -> dict[str, Any]:
    spec = read_yaml(path)
    for key in ("name", "source", "verify"):
        if key not in spec:
            raise ValueError(f"{path}: missing '{key}'")
    return spec


def dataset_root(spec: dict[str, Any], data_dir: str | Path = "data") -> Path:
    src = spec["source"]
    if src["kind"] == "local":
        return Path(src["path"])
    return Path(data_dir) / spec["name"]


def verify(spec: dict[str, Any], root: Path) -> dict[str, Any]:
    """Check every pinned file and tree hash under root. Raises on any mismatch."""
    out: dict[str, Any] = {"files": {}, "trees": {}}
    problems = []
    for rel, expected in sorted((spec["verify"].get("files") or {}).items()):
        p = root / rel
        actual = sha256_file(p) if p.is_file() else None
        out["files"][rel] = actual
        if actual != expected:
            problems.append(f"file {rel}: expected {expected}, got {actual}")
    for rel, entry in sorted((spec["verify"].get("trees") or {}).items()):
        p = root / rel
        pattern = entry.get("glob", "**/*")
        actual, count = tree_sha256(p, pattern) if p.is_dir() else (None, 0)
        out["trees"][rel] = {"sha256": actual, "files": count}
        if actual != entry["sha256"] or count != entry["files"]:
            problems.append(f"tree {rel}: expected {entry['sha256']} ({entry['files']} files), "
                            f"got {actual} ({count} files)")
    if problems:
        raise VerificationError("; ".join(problems))
    return out


def _download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp, tmp.open("wb") as fh:
        shutil.copyfileobj(resp, fh)
    tmp.replace(dest)


def _extract(archive: Path, kind: str, target: Path, strip: int) -> None:
    staging = target.with_name(target.name + ".extract")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    if kind == "tar.gz":
        with tarfile.open(archive, "r:gz") as tf:
            tf.extractall(staging, filter="data")  # rejects absolute paths, links outside, devices
    elif kind == "zip":
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                dest = (staging / info.filename).resolve()
                if not dest.is_relative_to(staging.resolve()):
                    raise VerificationError(f"zip entry escapes target: {info.filename}")
            zf.extractall(staging)
    else:
        raise ValueError(f"unknown archive kind {kind!r}")
    src = staging
    for _ in range(strip):
        children = [c for c in src.iterdir()]
        if len(children) != 1 or not children[0].is_dir():
            raise VerificationError("strip_components: archive has no single top directory")
        src = children[0]
    if target.exists():
        shutil.rmtree(target)
    shutil.move(str(src), str(target))
    shutil.rmtree(staging, ignore_errors=True)


def fetch(spec_path: str | Path, data_dir: str | Path = "data", *,
          allow_archive_drift: bool = False, force: bool = False) -> FetchReport:
    spec = load_spec(spec_path)
    src = spec["source"]
    root = dataset_root(spec, data_dir)
    report = FetchReport(name=spec["name"], root=str(root),
                         archive_sha256_expected=src.get("sha256"))
    if src["kind"] == "local":
        report.verified = verify(spec, root)
        return report
    if root.exists() and not force:
        try:
            report.verified = verify(spec, root)
            return report
        except VerificationError:
            pass  # re-download below
    downloads = Path(data_dir) / "_downloads"
    archive = downloads / f"{spec['name']}.{src['kind']}"
    _download(src["url"], archive)
    report.archive_sha256 = sha256_file(archive)
    if src.get("sha256") and report.archive_sha256 != src["sha256"]:
        report.archive_drift = True
        if not allow_archive_drift:
            raise VerificationError(
                f"archive sha256 {report.archive_sha256} != pinned {src['sha256']} "
                "(re-run with --allow-archive-drift to fall back to file/tree verification)")
    if src["kind"] == "file":
        root.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(archive, root / src["filename"])
    else:
        _extract(archive, src["kind"], root, int(src.get("strip_components", 0)))
    report.verified = verify(spec, root)
    return report
