"""Run analysis tools in local containers (DESIGN §8.1, v0.2).

Design rules enforced here:

* Images are referenced **by digest** from ``specs/tools/*.yaml``; nothing is built from
  ``latest``. Images are pulled from their public registries and never redistributed.
* Scans run with ``--network none``. The only step that uses the network is
  ``atb deps resolve`` (Maven Central, for CodeQL's type information), and it runs in
  its own container whose result is checked against a committed SHA-256 lock.
* Source trees are mounted read-only; only the output directory is writable.
* The container engine is the ``docker`` CLI found via ``ATB_DOCKER`` or ``PATH``; the
  daemon is whatever ``DOCKER_HOST``/the current context points at (for example a local
  Rancher Desktop VM). Nothing here talks to a remote cluster.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..util import read_yaml

DOCKER_ENV = "ATB_DOCKER"


class ScanError(RuntimeError):
    pass


def docker_cli() -> str:
    explicit = os.environ.get(DOCKER_ENV)
    if explicit:
        return explicit
    found = shutil.which("docker")
    if not found:
        raise ScanError("no container CLI found: install Docker/Rancher Desktop or set "
                        f"{DOCKER_ENV} to the docker binary")
    return found


@dataclass
class Mount:
    host: Path
    container: str
    read_only: bool = True

    def arg(self) -> str:
        return f"{self.host.resolve()}:{self.container}" + (":ro" if self.read_only else "")


@dataclass
class ContainerRun:
    image: str  # name@sha256:digest
    command: list[str]
    mounts: list[Mount] = field(default_factory=list)
    workdir: str | None = None
    network: bool = False
    env: dict[str, str] = field(default_factory=dict)

    name: str = field(default_factory=lambda: f"atb-{uuid.uuid4().hex[:12]}")

    def argv(self, docker: str) -> list[str]:
        if "@sha256:" not in self.image:
            raise ScanError(f"image must be pinned by digest: {self.image}")
        out = [docker, "run", "--rm", "--name", self.name]
        if not self.network:
            out += ["--network", "none"]
        for m in self.mounts:
            out += ["-v", m.arg()]
        if self.workdir:
            out += ["-w", self.workdir]
        for k, v in sorted(self.env.items()):
            out += ["-e", f"{k}={v}"]
        return out + [self.image, *self.command]


def run_container(job: ContainerRun, *, timeout_s: int, log_path: Path | None = None
                  ) -> dict[str, Any]:
    """Run one container job; raise on failure or timeout. Returns timing and exit info."""
    docker = docker_cli()
    argv = job.argv(docker)
    started = time.monotonic()
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s,
                              check=False)
    except subprocess.TimeoutExpired as exc:
        # Killing the CLI does not stop the container; stop it by its unique name so a
        # timed-out job cannot keep loading the VM (seen 2026-11-30).
        killed = _kill(docker, job.name)
        raise ScanError(f"container job exceeded {timeout_s}s: {job.command[:3]}; "
                        f"container {job.name} {'killed' if killed else 'could not be killed'}"
                        ) from exc
    elapsed = time.monotonic() - started
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(proc.stdout + "\n--- stderr ---\n" + proc.stderr, encoding="utf-8")
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout)[-800:]
        raise ScanError(f"container job failed with exit {proc.returncode}: {tail}")
    return {"seconds": round(elapsed, 1), "exit": proc.returncode, "network": job.network,
            "image": job.image}


def _kill(docker: str, name: str) -> bool:
    try:
        return subprocess.run([docker, "kill", name], capture_output=True, timeout=120,
                              check=False).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def load_tool_spec(path: str | Path) -> dict[str, Any]:
    spec = read_yaml(path)
    for key in ("name", "version", "tier", "license"):
        if key not in spec:
            raise ValueError(f"{path}: missing '{key}'")
    return spec
