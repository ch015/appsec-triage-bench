"""Run manifest (DESIGN §9.3).

Records what is needed to trace and repeat a run. It omits the host name, user name
and absolute paths (I-11), and records only the hash of the sanitising salt (I-06),
so a manifest can be shared as is.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

from . import __version__


def display_path(p: str | os.PathLike[str]) -> str:
    """How a path appears in any artefact: relative to the working directory when it is
    inside it, otherwise ``external:<file name>``. Never an absolute path."""
    path = Path(p)
    try:
        rel = path.resolve().relative_to(Path.cwd().resolve())
        return rel.as_posix()
    except ValueError:
        return f"external:{path.name}"


def _norm_arg(a: str) -> str:
    return display_path(a) if os.path.isabs(a) else a


def _git() -> dict[str, Any]:
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                                check=True, timeout=10).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, check=True,
                               timeout=10).stdout.strip() != ""
        return {"commit": commit, "dirty": dirty}
    except (OSError, subprocess.SubprocessError):
        return {"commit": None, "dirty": None}


def installed_distributions() -> dict[str, str]:
    """Every distribution in the running environment (I-12), name lower-cased."""
    out = {}
    for d in metadata.distributions():
        name = (d.metadata["Name"] or "").lower()
        if name:
            out[name] = d.version
    return dict(sorted(out.items()))


def build_manifest(run_id: str, exp: dict[str, Any], input_hashes: dict[str, str],
                   dataset_verified: dict[str, Any], argv: list[str], *, phase: str,
                   prereg: dict[str, Any] | None, salt: dict[str, str],
                   uv_lock_sha256: str | None) -> dict[str, Any]:
    return {
        "schema": "atb-manifest/0.2",
        "run_id": run_id,
        "phase": phase,
        "prereg": prereg,
        "package_version": __version__,
        "created_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": [_norm_arg(a) for a in argv],
        "git": _git(),
        "python": sys.version.split()[0],
        "platform": {"system": platform.system(), "machine": platform.machine()},
        "uv_lock_sha256": uv_lock_sha256,
        "dependencies": installed_distributions(),
        "inputs_sha256": dict(sorted(input_hashes.items())),
        "dataset_verified": dataset_verified,
        "sanitize_salt_sha256": salt["sha256"],
        "sanitize_salt_source": salt["source"],
        "seeds": {"split": (exp.get("split") or {}).get("seed"),
                  "statistics": (exp.get("statistics") or {}).get("seed")},
        "external_services": {"network_used": False,
                              "note": "atb run reads local files only; atb fetch is separate"},
        "llm": None,
    }
