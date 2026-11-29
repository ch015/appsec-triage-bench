"""Run manifest (DESIGN §9.3).

Records what is needed to trace and repeat a run. It deliberately omits the host
name, user name and absolute paths so a manifest can be published as is.
"""

from __future__ import annotations

import platform
import subprocess
import sys
from datetime import UTC, datetime
from importlib import metadata
from typing import Any

from . import __version__

_PACKAGES = ("appsec-triage-bench", "PyYAML", "jsonschema")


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


def build_manifest(run_id: str, exp: dict[str, Any], input_hashes: dict[str, str],
                   dataset_verified: dict[str, Any], argv: list[str]) -> dict[str, Any]:
    versions = {}
    for pkg in _PACKAGES:
        try:
            versions[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            versions[pkg] = None
    return {
        "schema": "atb-manifest/0.1",
        "run_id": run_id,
        "package_version": __version__,
        "created_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": argv,
        "git": _git(),
        "python": sys.version.split()[0],
        "platform": {"system": platform.system(), "machine": platform.machine()},
        "dependencies": versions,
        "inputs_sha256": dict(sorted(input_hashes.items())),
        "dataset_verified": dataset_verified,
        "seeds": {"split": (exp.get("split") or {}).get("seed"),
                  "statistics": (exp.get("statistics") or {}).get("seed")},
        "external_services": {"network_used": False,
                              "note": "atb run reads local files only; atb fetch is separate"},
        "llm": None,
    }
