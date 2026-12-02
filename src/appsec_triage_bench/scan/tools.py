"""Tool adapters: scan trees, Semgrep CE, CodeQL CLI, Maven dependency snapshot.

Every scan writes ``<out>.scan.json`` next to the SARIF: tool, version, image digest,
arguments, durations and the SARIF's SHA-256. ``atb run`` hashes the SARIF itself, so a
re-scan that yields different output gets a different run_id.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import time
from pathlib import Path
from typing import Any

from ..datasets.fetch import fetch
from ..util import sha256_file, write_json
from .runner import ContainerRun, Mount, ScanError, load_tool_spec, run_container

# One scan (all its containers) stops after this many seconds; the container is killed
# by name. Default 30 minutes; ATB_SCAN_TIMEOUT_S raises it for large code bases.
SCAN_TIMEOUT_S = int(os.environ.get("ATB_SCAN_TIMEOUT_S", str(30 * 60)))


# ---------------------------------------------------------------- scan tree
def build_scan_tree(ds, san, cache: Path, data_dir: str) -> Path:
    """Sanitised test cases + the dataset's support files (helpers, build file).

    Laid out like the original project so a tool that wants a project (CodeQL reads the
    Maven pom to type-check) sees one. Lives in the local cache; never committed."""
    layout = ds.spec["layout"]
    st = ds.spec.get("scan_tree") or {}
    tree = Path(data_dir) / "cache" / "scan-trees" / ds.spec["name"] / cache.name
    if tree.exists():
        shutil.rmtree(tree)
    cases_dir = tree / st.get("cases_dir", layout["testcode_dir"])
    cases_dir.mkdir(parents=True)
    for rel in sorted(san.files.values()):
        shutil.copyfile(cache / rel, cases_dir / Path(rel).name)
    for rel in st.get("extra_dirs", []):
        shutil.copytree(ds.root / rel, tree / rel)
    for rel in st.get("extra_files", []):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ds.root / rel, tree / rel)
    return tree


# ---------------------------------------------------------------- Semgrep CE
OWN_SEMGREP_RULES = {"java": "rules/semgrep/java-servlet-security.yaml",
                     "python": "rules/semgrep/python-security.yaml",
                     "go": "rules/semgrep/go-security.yaml"}


def scan_semgrep(tree: Path, out_sarif: Path, spec_path: str, repo_root: Path,
                 provenance: dict[str, Any] | None = None,
                 config: str | list[str] | None = None) -> dict[str, Any]:
    """Semgrep CE with the spec's own rules, or ``config``: local rules files, or the
    names ``java``/``python``/``go`` for this project's own rule sets (registry configs
    such as ``p/...`` would need the network and are refused)."""
    spec = load_tool_spec(spec_path)
    configs = [config] if isinstance(config, str) else list(config or [])
    rules = [(repo_root / OWN_SEMGREP_RULES[c]).resolve() if c in OWN_SEMGREP_RULES
             else Path(c).resolve() for c in configs] or [(repo_root / spec["rules"]).resolve()]
    for r, given in zip(rules, configs or [spec["rules"]], strict=True):
        if not r.is_file():
            raise ScanError(f"rules file not found: {given} (a local YAML file or one of "
                            f"{', '.join(OWN_SEMGREP_RULES)}; scans run without network)")
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    mounts = [Mount(r.parent, f"/rules/{k}") for k, r in enumerate(rules)]
    args = [x for k, r in enumerate(rules) for x in ("--config", f"/rules/{k}/{r.name}")]
    job = ContainerRun(
        image=spec["image"],
        command=[*spec["command"], *args, "--output", "/out/" + out_sarif.name, "."],
        mounts=[*mounts, Mount(tree, "/src"), Mount(out_sarif.parent, "/out", read_only=False)],
        workdir="/src")
    log = out_sarif.with_suffix(".log")
    info = run_container(job, timeout_s=SCAN_TIMEOUT_S, log_path=log)
    warnings = []
    if log.is_file() and re.search(r"\bon 0 files\b", log.read_text(errors="replace")):
        # e.g. Java-only rules on a Python tree: 0 results would read as "clean" (m-10)
        warnings.append("Semgrep scanned 0 files: no rule matches the languages in this "
                        "tree. 0 results here does not mean the code is clean; pass "
                        "--config python|go|java or your own rules")
    return _record(out_sarif, spec, {"scan": info, "rules": [r.name for r in rules],
                                     "rules_sha256": [sha256_file(r) for r in rules],
                                     **({"warnings": warnings} if warnings else {}),
                                     **(provenance or {})})


# ---------------------------------------------------------------- Maven deps (for CodeQL)
def lock_of(m2: Path) -> dict[str, str]:
    return {p.relative_to(m2).as_posix(): sha256_file(p)
            for p in sorted(m2.rglob("*")) if p.suffix in (".jar", ".pom") and p.is_file()}


def write_lock_file(path: Path, lock: dict[str, str]) -> None:
    """``sha256sum`` format: "<sha256>  <relative path>" per line, sorted by path.

    (A JSON map of artefact name → hash made secret scanners read names such as
    "...-api-..." followed by a 64-hex value as API keys.)"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{h}  {rel}\n" for rel, h in sorted(lock.items())),
                    encoding="utf-8")


def read_lock_file(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            h, rel = line.split("  ", 1)
            out[rel] = h
    return out


def resolve_deps(ds, spec_path: str, data_dir: str, *, write_lock: bool = False
                 ) -> dict[str, Any]:
    """Download the dataset's declared Maven dependencies (network: Maven Central only)
    into ``<data_dir>/tools/m2/<dataset>`` and check them against the committed lock."""
    spec = load_tool_spec(spec_path)
    m2 = Path(data_dir) / "tools" / "m2" / ds.spec["name"]
    m2.mkdir(parents=True, exist_ok=True)
    job = ContainerRun(image=spec["image"], command=spec["command"],
                       mounts=[Mount(ds.root, "/proj"), Mount(m2, "/m2", read_only=False)],
                       workdir="/proj", network=True)
    info = run_container(job, timeout_s=SCAN_TIMEOUT_S, log_path=m2.parent / "resolve.log")
    lock = lock_of(m2)
    lock_path = Path(spec["lock"])
    if write_lock:
        write_lock_file(lock_path, lock)
    elif not lock_path.is_file():
        raise ScanError(f"no lock file {lock_path}; run with --write-lock once and commit it")
    else:
        expected = read_lock_file(lock_path)
        missing = sorted(set(expected) - set(lock))
        extra = sorted(set(lock) - set(expected))
        changed = sorted(k for k in expected if k in lock and lock[k] != expected[k])
        if missing or changed or extra:
            raise ScanError(f"dependency snapshot differs from lock: {len(missing)} missing, "
                            f"{len(changed)} changed, {len(extra)} not in lock "
                            f"(e.g. {(missing + changed + extra)[:2]})")
    return {"resolve": info, "files": len(lock), "m2": str(m2)}


# ---------------------------------------------------------------- CodeQL CLI
def codeql_arch() -> str:
    m = platform.machine().lower()
    return "linux-arm64" if m in ("arm64", "aarch64") else "linux64"


def fetch_codeql(spec_path: str, data_dir: str) -> Path:
    spec = load_tool_spec(spec_path)
    bundle_spec = spec["bundles"][codeql_arch()]
    rep = fetch(bundle_spec, data_dir)
    return Path(rep.root) / "codeql"


def scan_codeql(tree: Path, out_sarif: Path, spec_path: str, data_dir: str, ds,
                repo_root: Path | None = None, provenance: dict[str, Any] | None = None
                ) -> dict[str, Any]:
    """CodeQL buildless Java extraction + analysis, both with ``--network none``.

    Buildless extraction asks Maven for the classpath, so the job runs in the pinned
    Maven image with a *copy* of the locked dependency snapshot as its local repository
    (the verified snapshot itself stays untouched)."""
    spec = load_tool_spec(spec_path)
    repo_root = repo_root or Path(__file__).resolve().parents[3]
    codeql = fetch_codeql(spec_path, data_dir)  # verifies the bundle (no download if present)
    m2 = Path(data_dir) / "tools" / "m2" / ds.spec["name"]
    if spec.get("needs_maven_deps") and not m2.is_dir():
        raise ScanError("CodeQL needs the dataset's Maven dependencies for type information: "
                        "run `atb deps resolve` first")
    suite = (repo_root / spec["query_suite"]).resolve()
    work = out_sarif.parent / (out_sarif.stem + ".codeql-work")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    mounts = [Mount(codeql, "/opt/codeql"), Mount(tree, "/src"), Mount(work, "/work", False),
              Mount(suite.parent, "/qls")]
    if m2.is_dir():
        shutil.copytree(m2, work / "m2")
        mounts.append(Mount(work / "m2", "/root/.m2/repository", False))
    cq = "/opt/codeql/codeql"
    # One deadline for the whole scan (m-04): analyze gets what create left over.
    started = time.monotonic()
    create = run_container(ContainerRun(
        image=spec["image"], mounts=mounts,
        command=[cq, "database", "create", "/work/db", "--language=java", "--build-mode=none",
                 "--source-root=/src", *spec.get("create_args", [])]),
        timeout_s=SCAN_TIMEOUT_S, log_path=work / "create.log")
    remaining = max(1, int(SCAN_TIMEOUT_S - (time.monotonic() - started)))
    analyze = run_container(ContainerRun(
        image=spec["image"], mounts=mounts,
        command=[cq, "database", "analyze", "/work/db", f"/qls/{suite.name}",
                 "--search-path=/opt/codeql", "--format=sarif-latest",
                 "--output=/work/result.sarif", *spec.get("analyze_args", [])]),
        timeout_s=remaining, log_path=work / "analyze.log")
    shutil.copyfile(work / "result.sarif", out_sarif)
    javac_errors = work / "db" / "log" / "javac-errors.log"
    n_err = (sum(1 for _ in javac_errors.open(encoding="utf-8", errors="replace"))
             if javac_errors.is_file() else None)
    shutil.rmtree(work / "db", ignore_errors=True)
    shutil.rmtree(work / "m2", ignore_errors=True)
    return _record(out_sarif, spec, {"create": create, "analyze": analyze,
                                     "arch": codeql_arch(), "javac_error_lines": n_err,
                                     "query_suite_sha256": sha256_file(suite),
                                     **(provenance or {})})


def _record(out_sarif: Path, spec: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    rec = {"tool": spec["name"], "version": spec["version"], "tier": spec["tier"],
           "license": spec["license"], "image": spec.get("image"),
           "sarif_sha256": sha256_file(out_sarif), **extra}
    write_json(out_sarif.with_suffix(".scan.json"), rec)
    return rec
