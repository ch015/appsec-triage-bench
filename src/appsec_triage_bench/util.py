"""Small deterministic I/O and hashing helpers.

Every artefact the benchmark writes goes through these helpers so that the same
input produces byte-identical output (DESIGN §9.4): keys are sorted, floats are
rounded to a fixed number of digits and NaN is rejected.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import yaml

FLOAT_DIGITS = 6


def _round(obj: Any) -> Any:
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            raise ValueError("NaN/Inf is not allowed in benchmark output; use None for N/A")
        r = round(obj, FLOAT_DIGITS)
        return 0.0 if r == 0 else r  # normalise -0.0
    if isinstance(obj, dict):
        return {str(k): _round(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_round(v) for v in obj]
    return obj


def canonical_json(obj: Any) -> str:
    return json.dumps(_round(obj), sort_keys=True, ensure_ascii=False, indent=2) + "\n"


def write_json(path: str | Path, obj: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(canonical_json(obj), encoding="utf-8")


def write_jsonl(path: str | Path, rows: Iterable[Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(_round(row), sort_keys=True, ensure_ascii=False,
                                separators=(",", ":")))
            fh.write("\n")


def read_jsonl(path: str | Path) -> Iterator[Any]:
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_yaml(path: str | Path) -> Any:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_sha256(root: str | Path, pattern: str = "**/*") -> tuple[str, int]:
    """Hash a directory as sorted ``relpath\\0sha256\\n`` lines.

    Unlike an archive hash this does not depend on how the archive was compressed,
    so it stays stable when a forge re-creates its source tarballs.
    Returns (hash, number of files).
    """
    base = Path(root)
    files = sorted(p for p in base.glob(pattern) if p.is_file())
    h = hashlib.sha256()
    for p in files:
        rel = p.relative_to(base).as_posix()
        h.update(f"{rel}\0{sha256_file(p)}\n".encode())
    return h.hexdigest(), len(files)


def stable_hash_int(*parts: object) -> int:
    """Deterministic integer hash (Python's hash() is salted per process)."""
    data = "\x1f".join(str(p) for p in parts).encode("utf-8")
    return int.from_bytes(hashlib.sha256(data).digest()[:8], "big")
