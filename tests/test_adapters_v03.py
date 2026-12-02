"""v0.3 tool adapters with a fake docker: Bandit, Trivy, gosec, SpotBugs, Semgrep config."""

import json
import stat

import pytest

from appsec_triage_bench.scan import adapters
from appsec_triage_bench.scan.runner import ScanError
from appsec_triage_bench.scan.tools import scan_semgrep

FAKE = r'''#!/bin/sh
# Records its arguments; writes x.sarif into the /out or /work mount, like a tool would.
echo "$@" >> "$FAKE_DOCKER_LOG"
prev=""
for a in "$@"; do
  case "$prev" in -v) case "$a" in
    *:/out) d="${a%%:/out}"; printf '%s' "$SARIF" > "$d/x.sarif";;
    *:/work) d="${a%%:/work}"; printf '%s' "$SARIF" > "$d/x.sarif";;
  esac;; esac
  prev="$a"
done
exit 0
'''
SARIF = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[]}]}'


@pytest.fixture
def docker(tmp_path, monkeypatch):
    exe = tmp_path / "docker"
    exe.write_text(FAKE)
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "docker.log"
    monkeypatch.setenv("ATB_DOCKER", str(exe))
    monkeypatch.setenv("FAKE_DOCKER_LOG", str(log))
    monkeypatch.setenv("SARIF", SARIF)
    return log


def _calls(log):
    return log.read_text().splitlines()


def test_bandit_needs_install_then_scans_offline(repo_root, tmp_path, docker):
    tree = tmp_path / "tree"
    tree.mkdir()
    data = tmp_path / "data"
    out = tmp_path / "s" / "x.sarif"
    with pytest.raises(ScanError, match="atb tools fetch --tool bandit"):
        adapters.scan_bandit(tree, out, "specs/tools/bandit.yaml", str(data))
    rep = adapters.fetch_bandit("specs/tools/bandit.yaml", str(data), repo_root)
    install = _calls(docker)[-1]
    assert "--network none" not in install          # the install step is the networked one
    assert "--require-hashes" in install and "--only-binary=:all:" in install
    assert rep["lock_sha256"]
    rec = adapters.scan_bandit(tree, out, "specs/tools/bandit.yaml", str(data))
    scan = _calls(docker)[-1]
    assert "--network none" in scan and "/opt/bandit:ro" in scan and ":/src:ro" in scan
    assert "-m bandit -r . -f sarif" in scan and "PYTHONPATH=/opt/bandit" in scan
    assert rec["tool"] == "bandit" and rec["tier"] == "public"


def test_trivy_scan_is_offline_and_records_db_date(repo_root, tmp_path, docker):
    tree = tmp_path / "tree"
    tree.mkdir()
    data = tmp_path / "data"
    out = tmp_path / "x.sarif"
    with pytest.raises(ScanError, match="atb tools fetch --tool trivy"):
        adapters.scan_trivy(tree, out, "specs/tools/trivy.yaml", str(data))
    db = data / "tools" / "trivy-cache" / "db"
    db.mkdir(parents=True)
    (db / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": "2026-12-02"}))
    rec = adapters.scan_trivy(tree, out, "specs/tools/trivy.yaml", str(data))
    scan = _calls(docker)[-1]
    for flag in ("--network none", "--skip-db-update", "--offline-scan", "--scanners vuln",
                 "--format sarif", "trivy-cache:/cache:ro"):
        assert flag in scan
    assert rec["db"]["UpdatedAt"] == "2026-12-02"


def test_gosec_needs_modules_and_runs_without_proxy(repo_root, tmp_path, docker):
    tree = tmp_path / "proj"
    tree.mkdir()
    (tree / "go.mod").write_text("module x\n")
    data = tmp_path / "data"
    binary = data / "tools" / "gosec-2.30.0" / "bin" / "gosec"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"bin")
    out = tmp_path / "x.sarif"
    with pytest.raises(ScanError, match="atb deps resolve --go"):
        adapters.scan_gosec(tree, out, "specs/tools/gosec.yaml", str(data))
    adapters.resolve_go_modules(tree, "specs/tools/gosec.yaml", str(data))
    dl = _calls(docker)[-1]
    assert "--network none" not in dl  # module download uses the network
    assert f"{tree.resolve()}:" not in dl  # ...on a copy of go.mod/go.sum, never the tree
    assert ".modfiles:/src" in dl and "go mod download" in dl
    adapters.scan_gosec(tree, out, "specs/tools/gosec.yaml", str(data))
    scan = _calls(docker)[-1]
    assert "--network none" in scan and "GOPROXY=off" in scan and "-no-fail" in scan
    with pytest.raises(ScanError, match="no go.mod"):
        adapters.resolve_go_modules(tmp_path, "specs/tools/gosec.yaml", str(data))


def test_spotbugs_compiles_support_separately_and_filters(repo_root, tmp_path, docker):
    data = tmp_path / "data"
    dist = data / "tools" / "spotbugs-4.10.5" / "lib"
    dist.mkdir(parents=True)
    (dist / "spotbugs.jar").write_bytes(b"x")
    plug = data / "tools" / "findsecbugs-1.14.0" / "findsecbugs-plugin-1.14.0.jar"
    plug.parent.mkdir(parents=True)
    plug.write_bytes(b"x")
    tree = tmp_path / "tree"
    (tree / "src").mkdir(parents=True)
    (tree / "src" / "A.java").write_text("class A {}\n")
    support = tmp_path / "support"
    support.mkdir()
    (support / "S.java").write_text("class S {}\n")
    jars = tmp_path / "m2" / "g"
    jars.mkdir(parents=True)
    (jars / "dep.jar").write_bytes(b"x")
    out = tmp_path / "out" / "x.sarif"
    rec = adapters.scan_spotbugs(tree, out, "specs/tools/spotbugs.yaml", str(data), repo_root,
                                 aux_jars=tmp_path / "m2", compile_sources=["src"],
                                 support_sources=[support])
    calls = _calls(docker)
    assert len(calls) == 3 and all("--network none" in c for c in calls)
    work = out.parent / "x.spotbugs-work"
    assert "/support/0/S.java" in (work / "support.args").read_text()
    assert "/src/src/A.java" in (work / "javac.args").read_text()
    assert "/work/support-classes" in (work / "aux.txt").read_text()
    analyze = calls[-1]
    assert "-include /filters/security-only.xml" in analyze and "-pluginList" in analyze
    assert analyze.rstrip().endswith("/work/classes")
    assert rec["tool"] == "spotbugs" and out.is_file()
    with pytest.raises(ScanError, match="compiled classes"):
        adapters.scan_spotbugs(tree, out, "specs/tools/spotbugs.yaml", str(data), repo_root)


def test_semgrep_takes_a_local_config_and_refuses_registry(repo_root, tmp_path, docker):
    tree = tmp_path / "tree"
    tree.mkdir()
    rules = tmp_path / "mine.yaml"
    rules.write_text("rules: []\n")
    scan_semgrep(tree, tmp_path / "x.sarif", "specs/tools/semgrep-ce.yaml", repo_root,
                 config=str(rules))
    assert "/rules/0/mine.yaml" in _calls(docker)[-1]
    with pytest.raises(ScanError, match="local YAML"):
        scan_semgrep(tree, tmp_path / "x.sarif", "specs/tools/semgrep-ce.yaml", repo_root,
                     config="p/default")


def test_rmtree_force_removes_read_only_trees(tmp_path):
    d = tmp_path / "mod" / "a"
    d.mkdir(parents=True)
    (d / "f").write_text("x")
    (d / "f").chmod(0o444)
    d.chmod(0o555)
    adapters.rmtree_force(tmp_path / "mod")
    assert not (tmp_path / "mod").exists()


def test_scan_cli_requires_a_target(repo_root, capsys):
    from appsec_triage_bench.cli import main

    assert main(["scan", "--tool", "bandit", "--out", "x.sarif"]) == 2
    assert "--tree" in capsys.readouterr().err


def test_maven_build_works_on_a_copy_and_needs_classes(repo_root, tmp_path, docker):
    tree = tmp_path / "proj"
    tree.mkdir()
    with pytest.raises(ScanError, match="no pom.xml"):
        adapters.build_maven(tree, str(tmp_path / "data"),
                             "specs/tools/maven-deps-benchmark-java.yaml")
    (tree / "pom.xml").write_text("<project/>")
    with pytest.raises(ScanError, match="no classes"):
        adapters.build_maven(tree, str(tmp_path / "data"),
                             "specs/tools/maven-deps-benchmark-java.yaml")
    call = _calls(docker)[-1]
    assert "--network none" not in call and "compile" in call
    assert f"{tree.resolve()}:" not in call  # the user's checkout is not mounted
    assert (tmp_path / "data" / "tools" / "builds" / "proj" / "src" / "pom.xml").is_file()


def test_scan_timeout_can_be_raised(monkeypatch):
    import importlib

    from appsec_triage_bench.scan import tools

    try:
        monkeypatch.setenv("ATB_SCAN_TIMEOUT_S", "7200")
        assert importlib.reload(tools).SCAN_TIMEOUT_S == 7200
        monkeypatch.delenv("ATB_SCAN_TIMEOUT_S")
        assert importlib.reload(tools).SCAN_TIMEOUT_S == 1800
    finally:
        importlib.reload(tools)
