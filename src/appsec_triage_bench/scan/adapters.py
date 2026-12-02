"""v0.3 tool adapters: Bandit, Trivy, gosec, SpotBugs + Find Security Bugs.

Same rules as Semgrep/CodeQL (scan/runner.py): image by digest, ``--network none`` for
every scan, source mounted read-only. Networked steps are separate and explicit:
``atb tools fetch --tool X`` (install the tool / download the Trivy DB) and
``atb deps resolve --go DIR`` (Go modules for gosec).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from ..datasets.fetch import fetch
from ..util import sha256_file
from .runner import ContainerRun, Mount, ScanError, load_tool_spec, run_container
from .tools import SCAN_TIMEOUT_S, _record

FETCH_TIMEOUT_S = 30 * 60


def tool_dir(data_dir: str, spec: dict[str, Any]) -> Path:
    return Path(data_dir) / "tools" / f"{spec['name']}-{spec['version']}"


def rmtree_force(path: Path) -> None:
    """Remove a tree that may hold read-only files (the Go module cache does)."""
    import os
    import stat

    def onexc(func, p, _exc):
        os.chmod(p, stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
        func(p)

    if path.exists():
        for root, dirs, _files in os.walk(path):
            for d in dirs:
                os.chmod(Path(root) / d, stat.S_IRWXU)
        shutil.rmtree(path, onexc=onexc)


def _ensure(path: Path, what: str, how: str) -> Path:
    if not path.exists():
        raise ScanError(f"{what} not found at {path}: run `{how}` first")
    return path


# ---------------------------------------------------------------- Bandit
def fetch_bandit(spec_path: str, data_dir: str, repo_root: Path) -> dict[str, Any]:
    spec = load_tool_spec(spec_path)
    dest = tool_dir(data_dir, spec)
    lock = (repo_root / spec["lock"]).resolve()
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    info = run_container(ContainerRun(
        image=spec["image"], network=True,
        mounts=[Mount(lock.parent, "/lock"), Mount(dest, "/opt/bandit", False)],
        env={"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_CACHE_DIR": "1"},
        command=["pip", "install", "--quiet", "--no-deps", "--require-hashes",
                 "--only-binary=:all:", "--target", "/opt/bandit", "-r", f"/lock/{lock.name}"]),
        timeout_s=FETCH_TIMEOUT_S, log_path=dest.parent / f"{dest.name}.install.log")
    return {"tool": "bandit", "dir": str(dest), "install": info,
            "lock_sha256": sha256_file(lock)}


def scan_bandit(tree: Path, out_sarif: Path, spec_path: str, data_dir: str,
                provenance: dict[str, Any] | None = None) -> dict[str, Any]:
    spec = load_tool_spec(spec_path)
    tool = _ensure(tool_dir(data_dir, spec), "Bandit", "atb tools fetch --tool bandit")
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    info = run_container(ContainerRun(
        image=spec["image"], workdir="/src",
        mounts=[Mount(tool, "/opt/bandit"), Mount(tree, "/src"),
                Mount(out_sarif.parent, "/out", False)],
        env={"PYTHONPATH": "/opt/bandit", "HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1"},
        command=["python", "-m", "bandit", "-r", ".", "-f", "sarif", "-o",
                 f"/out/{out_sarif.name}", "--exit-zero", "-q"]),
        timeout_s=SCAN_TIMEOUT_S, log_path=out_sarif.with_suffix(".log"))
    return _record(out_sarif, spec, {"scan": info, **(provenance or {})})


# ---------------------------------------------------------------- Trivy
def _trivy_cache(data_dir: str) -> Path:
    return Path(data_dir) / "tools" / "trivy-cache"


def fetch_trivy_db(spec_path: str, data_dir: str) -> dict[str, Any]:
    spec = load_tool_spec(spec_path)
    cache = _trivy_cache(data_dir)
    cache.mkdir(parents=True, exist_ok=True)
    info = run_container(ContainerRun(
        image=spec["image"], network=True, mounts=[Mount(cache, "/cache", False)],
        command=["--cache-dir", "/cache", "image", "--download-db-only", "--quiet"]),
        timeout_s=FETCH_TIMEOUT_S, log_path=cache.parent / "trivy-db.log")
    return {"tool": "trivy", "cache": str(cache), "download": info, "db": trivy_db_meta(cache)}


def trivy_db_meta(cache: Path) -> dict[str, Any] | None:
    meta = cache / "db" / "metadata.json"
    if not meta.is_file():
        return None
    d = json.loads(meta.read_text(encoding="utf-8"))
    return {k: d.get(k) for k in ("Version", "UpdatedAt", "NextUpdate", "DownloadedAt")}


def scan_trivy(tree: Path, out_sarif: Path, spec_path: str, data_dir: str,
               provenance: dict[str, Any] | None = None) -> dict[str, Any]:
    spec = load_tool_spec(spec_path)
    cache = _ensure(_trivy_cache(data_dir) / "db", "Trivy DB",
                    "atb tools fetch --tool trivy").parent
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    info = run_container(ContainerRun(
        image=spec["image"], workdir="/src",
        mounts=[Mount(cache, "/cache"), Mount(tree, "/src"),
                Mount(out_sarif.parent, "/out", False)],
        command=["fs", "--cache-dir", "/cache", "--cache-backend", "memory",
                 "--skip-db-update", "--offline-scan", "--scanners", "vuln",
                 "--format", "sarif", "--output", f"/out/{out_sarif.name}", "--quiet", "."]),
        timeout_s=SCAN_TIMEOUT_S, log_path=out_sarif.with_suffix(".log"))
    return _record(out_sarif, spec, {"scan": info, "db": trivy_db_meta(cache),
                                     **(provenance or {})})


# ---------------------------------------------------------------- gosec
def fetch_gosec(spec_path: str, data_dir: str) -> dict[str, Any]:
    spec = load_tool_spec(spec_path)
    dest = tool_dir(data_dir, spec)
    if dest.exists():
        shutil.rmtree(dest)
    (dest / "bin").mkdir(parents=True)
    work = dest.parent / f"{dest.name}.build"
    work.mkdir(parents=True, exist_ok=True)
    info = run_container(ContainerRun(
        image=spec["image"], network=True,
        mounts=[Mount(dest / "bin", "/opt/gosec", False), Mount(work, "/build", False)],
        env={"GOBIN": "/opt/gosec", "GOMODCACHE": "/build/mod", "GOCACHE": "/build/cache",
             "GOTOOLCHAIN": "local", "GOFLAGS": "-trimpath", "CGO_ENABLED": "0"},
        command=["go", "install", spec["module"]]),
        timeout_s=FETCH_TIMEOUT_S, log_path=dest.parent / f"{dest.name}.install.log")
    rmtree_force(work)
    binary = dest / "bin" / "gosec"
    return {"tool": "gosec", "binary": str(binary), "sha256": sha256_file(binary),
            "install": info}


def _gomod(data_dir: str, tree: Path) -> Path:
    return Path(data_dir) / "tools" / "gomod" / tree.resolve().name


def resolve_go_modules(tree: Path, spec_path: str, data_dir: str) -> dict[str, Any]:
    """``go mod download`` for a Go module tree (network: the public Go module proxy and
    checksum database). Verified against the tree's own go.sum by the go command."""
    spec = load_tool_spec(spec_path)
    if not (tree / "go.mod").is_file():
        raise ScanError(f"{tree}: no go.mod")
    mod = _gomod(data_dir, tree)
    mod.mkdir(parents=True, exist_ok=True)
    # The go command may want to touch go.sum; give it a copy of go.mod/go.sum only, so
    # the user's checkout is never written to.
    work = mod.parent / f"{mod.name}.modfiles"
    if work.exists():
        rmtree_force(work)
    work.mkdir(parents=True)
    for f in ("go.mod", "go.sum", "go.work", "go.work.sum"):
        if (tree / f).is_file():
            shutil.copyfile(tree / f, work / f)
    info = run_container(ContainerRun(
        image=spec["image"], network=True, workdir="/src",
        mounts=[Mount(work, "/src", False), Mount(mod, "/gomod", False)],
        env={"GOMODCACHE": "/gomod", "GOCACHE": "/tmp/gocache", "GOTOOLCHAIN": "local",
             "GOFLAGS": "-mod=mod"},
        command=["go", "mod", "download"]),
        timeout_s=FETCH_TIMEOUT_S, log_path=mod.parent / f"{mod.name}.download.log")
    rmtree_force(work)
    files = sum(1 for p in mod.rglob("*") if p.is_file())
    return {"modules_dir": str(mod), "files": files, "download": info}


def scan_gosec(tree: Path, out_sarif: Path, spec_path: str, data_dir: str,
               provenance: dict[str, Any] | None = None) -> dict[str, Any]:
    spec = load_tool_spec(spec_path)
    binary = _ensure(tool_dir(data_dir, spec) / "bin" / "gosec", "gosec",
                     "atb tools fetch --tool gosec")
    mod = _ensure(_gomod(data_dir, tree), "Go modules for this tree",
                  f"atb deps resolve --go {tree}")
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    info = run_container(ContainerRun(
        image=spec["image"], workdir="/src",
        mounts=[Mount(binary.parent, "/opt/gosec"), Mount(tree, "/src"),
                Mount(mod, "/gomod"), Mount(out_sarif.parent, "/out", False)],
        env={"GOMODCACHE": "/gomod", "GOCACHE": "/tmp/gocache", "GOTOOLCHAIN": "local",
             "GOPROXY": "off", "GOFLAGS": "-mod=readonly", "GOSUMDB": "off"},
        command=["/opt/gosec/gosec", "-fmt", "sarif", "-out", f"/out/{out_sarif.name}",
                 "-no-fail", "-quiet", "./..."]),
        timeout_s=SCAN_TIMEOUT_S, log_path=out_sarif.with_suffix(".log"))
    return _record(out_sarif, spec, {"scan": info, "binary_sha256": sha256_file(binary),
                                     **(provenance or {})})


# ---------------------------------------------------------------- Maven build (SpotBugs input)
def build_maven(tree: Path, data_dir: str, spec_path: str) -> dict[str, Any]:
    """Compile a Maven project so SpotBugs has bytecode (network: Maven Central).

    The tree is copied first (the user's checkout is never written to), built with
    ``mvn -DskipTests compile`` in the pinned Maven image, and its compile-scope jars are
    copied next to it for SpotBugs' auxiliary classpath."""
    spec = load_tool_spec(spec_path)
    if not (tree / "pom.xml").is_file():
        raise ScanError(f"{tree}: no pom.xml")
    base = Path(data_dir) / "tools" / "builds" / tree.resolve().name
    copy, m2, jars = base / "src", base / "m2", base / "jars"
    if copy.exists():
        rmtree_force(copy)
    shutil.copytree(tree, copy, symlinks=True)
    m2.mkdir(parents=True, exist_ok=True)
    if jars.exists():
        rmtree_force(jars)
    jars.mkdir(parents=True)
    info = run_container(ContainerRun(
        image=spec["image"], network=True, workdir="/proj",
        mounts=[Mount(copy, "/proj", False), Mount(m2, "/m2", False),
                Mount(jars, "/jars", False)],
        command=["mvn", "-B", "-q", "-Dmaven.repo.local=/m2", "-DskipTests",
                 "-Drat.skip=true", "-Danimal.sniffer.skip=true", "-Djapicmp.skip=true",
                 "compile", "dependency:copy-dependencies", "-DincludeScope=compile",
                 "-DoutputDirectory=/jars"]),
        timeout_s=FETCH_TIMEOUT_S, log_path=base / "build.log")
    classes = copy / "target" / "classes"
    n = sum(1 for _ in classes.rglob("*.class")) if classes.is_dir() else 0
    if not n:
        raise ScanError(f"the build produced no classes under {classes}")
    return {"tree": str(copy), "classes": "target/classes", "class_files": n,
            "aux_jars": str(jars), "build": info}


# ---------------------------------------------------------------- SpotBugs + FSB
def fetch_spotbugs(spec_path: str, data_dir: str, repo_root: Path) -> dict[str, Any]:
    spec = load_tool_spec(spec_path)
    dist = fetch(repo_root / spec["distribution"], Path(data_dir) / "tools")
    plug = fetch(repo_root / spec["plugin"], Path(data_dir) / "tools")
    return {"tool": "spotbugs", "spotbugs": dist.root, "plugin": plug.root,
            "archive_sha256": dist.archive_sha256}


def _spotbugs_paths(spec: dict[str, Any], data_dir: str, repo_root: Path
                    ) -> tuple[Path, Path]:
    from ..datasets.fetch import load_spec

    tools = Path(data_dir) / "tools"
    dist = tools / load_spec(repo_root / spec["distribution"])["name"]
    plug_spec = load_spec(repo_root / spec["plugin"])
    plug = tools / plug_spec["name"] / plug_spec["source"]["filename"]
    _ensure(dist / "lib" / "spotbugs.jar", "SpotBugs", "atb tools fetch --tool spotbugs")
    _ensure(plug, "Find Security Bugs", "atb tools fetch --tool spotbugs")
    return dist, plug


def scan_spotbugs(tree: Path, out_sarif: Path, spec_path: str, data_dir: str,
                  repo_root: Path, *, classes: str | None = None,
                  aux_jars: Path | None = None, compile_sources: list[str] | None = None,
                  support_sources: list[Path] | None = None,
                  provenance: dict[str, Any] | None = None) -> dict[str, Any]:
    """Analyse compiled classes. Either ``classes`` (a directory inside ``tree`` that
    already holds .class files) or ``compile_sources`` (directories inside ``tree`` to
    compile with javac first, against the jars under ``aux_jars``)."""
    spec = load_tool_spec(spec_path)
    dist, plug = _spotbugs_paths(spec, data_dir, repo_root)
    filt = (repo_root / spec["include_filter"]).resolve()
    work = out_sarif.parent / (out_sarif.stem + ".spotbugs-work")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    mounts = [Mount(dist, "/opt/spotbugs"), Mount(plug.parent, "/opt/fsb"),
              Mount(filt.parent, "/filters"), Mount(tree, "/src"),
              Mount(work, "/work", False)]
    jars: list[str] = []
    if aux_jars is not None:
        mounts.append(Mount(aux_jars, "/aux"))
        jars = sorted(f"/aux/{p.relative_to(aux_jars).as_posix()}"
                      for p in aux_jars.rglob("*.jar"))
    (work / "aux.txt").write_text("\n".join(jars) + ("\n" if jars else ""), encoding="utf-8")
    steps: dict[str, Any] = {}
    if compile_sources:
        files = sorted(f"/src/{p.relative_to(tree).as_posix()}"
                       for d in compile_sources for p in (tree / d).rglob("*.java"))
        if not files:
            raise ScanError(f"no .java files under {compile_sources}")
        support = []
        for k, d in enumerate(support_sources or []):
            mounts.append(Mount(d, f"/support/{k}"))
            support += sorted(f"/support/{k}/{p.relative_to(d).as_posix()}"
                              for p in d.rglob("*.java"))
        # Support code is compiled to its own directory, so only the tree is analysed.
        if support:
            (work / "support.args").write_text("\n".join(
                ["-d", "/work/support-classes", "-g", "-nowarn", "-encoding", "UTF-8",
                 "-proc:none", "-cp", ":".join(jars) or "."] + support) + "\n",
                encoding="utf-8")
            steps["compile_support"] = run_container(ContainerRun(
                image=spec["image"], mounts=mounts, command=["javac", "@/work/support.args"]),
                timeout_s=SCAN_TIMEOUT_S, log_path=work / "javac-support.log")
            jars = [*jars, "/work/support-classes"]
            (work / "aux.txt").write_text("\n".join(jars) + "\n", encoding="utf-8")
        (work / "javac.args").write_text(
            "\n".join(["-d", "/work/classes", "-g", "-nowarn", "-encoding", "UTF-8",
                       "-proc:none", "-cp", ":".join(jars) or "."] + files) + "\n",
            encoding="utf-8")
        steps["compile"] = run_container(ContainerRun(
            image=spec["image"], mounts=mounts, command=["javac", "@/work/javac.args"]),
            timeout_s=SCAN_TIMEOUT_S, log_path=work / "javac.log")
        target, source_roots = "/work/classes", compile_sources
    elif classes:
        target, source_roots = f"/src/{classes}", ["src/main/java", "src", "."]
    else:
        raise ScanError("SpotBugs needs compiled classes: give --classes DIR (inside the "
                        "tree) or a dataset whose spec lists sources to compile")
    srcpath = ":".join(f"/src/{d}" for d in source_roots if (tree / d).is_dir())
    steps["analyze"] = run_container(ContainerRun(
        image=spec["image"], mounts=mounts,
        command=["java", *spec.get("jvm_args", []), "-jar", "/opt/spotbugs/lib/spotbugs.jar",
                 "-textui", *spec.get("args", []),
                 "-pluginList", f"/opt/fsb/{plug.name}",
                 "-include", f"/filters/{filt.name}",
                 "-auxclasspathFromFile", "/work/aux.txt",
                 "-sourcepath", srcpath or "/src",
                 f"-sarif=/work/{out_sarif.name}", target]),
        timeout_s=SCAN_TIMEOUT_S, log_path=work / "spotbugs.log")
    shutil.copyfile(work / out_sarif.name, out_sarif)
    shutil.rmtree(work / "classes", ignore_errors=True)
    shutil.rmtree(work / "support-classes", ignore_errors=True)
    return _record(out_sarif, spec, {**steps, "include_filter_sha256": sha256_file(filt),
                                     "plugin_sha256": sha256_file(plug),
                                     **(provenance or {})})
