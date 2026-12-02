#!/usr/bin/env bash
# Real-world validation of `atb triage` (docs/real-world-validation.md).
#
# Three public OSS projects in three languages, each at two pinned commits
# (specs/oss/*.yaml), scanned with real tools in local containers, then triaged:
# the older commit alone, the newer one with --baseline = the older triage.json.
#
#   scripts/real_world_validation.sh OUT_DIR [DATA_DIR]
#
# Needs a container engine (docker CLI, or ATB_DOCKER). Network is used only by the
# steps that say so: fetching the sources, `atb tools fetch`, `atb deps resolve`.
# Resumable: a step whose marker exists in OUT_DIR/done is skipped, so after an
# interruption the same command continues. Logs: OUT_DIR/logs/<step>.log.
set -euo pipefail

OUT=${1:?usage: $0 OUT_DIR [DATA_DIR]}
DATA=${2:-data}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
mkdir -p "$OUT/done" "$OUT/logs" "$OUT/sarif"
ATB=(uv run --locked atb)

step() {  # step NAME CMD... : run once, log, record seconds
  local name=$1; shift
  if [ -f "$OUT/done/$name" ]; then echo "skip  $name"; return 0; fi
  echo "run   $name"
  local t0; t0=$(date +%s)
  if "$@" > "$OUT/logs/$name.log" 2>&1; then
    echo $(( $(date +%s) - t0 )) > "$OUT/done/$name"
  else
    echo "FAIL  $name (see $OUT/logs/$name.log)"; return 1
  fi
}

triage_step() {  # triage_step NAME CODE_FILE CMD... : exit 0/1 are both results
  local name=$1 codefile=$2; shift 2
  if [ -f "$OUT/done/$name" ]; then echo "skip  $name"; return 0; fi
  echo "run   $name"
  local t0 rc=0; t0=$(date +%s)
  "$@" > "$OUT/logs/$name.log" 2>&1 || rc=$?
  if [ "$rc" -gt 1 ]; then echo "FAIL  $name (exit $rc)"; return 1; fi
  echo "$rc" > "$codefile"
  echo $(( $(date +%s) - t0 )) > "$OUT/done/$name"
}

# ---- tools (network: PyPI, GitHub releases, Maven Central, Go proxy, Trivy DB)
for t in bandit trivy gosec spotbugs; do
  step "tools-$t" "${ATB[@]}" tools fetch --tool "$t" --data-dir "$DATA"
done

src() { echo "$DATA/oss/oss-$1-$2"; }

scan_python() {  # name version
  local n=$1 v=$2 tree; tree=$(src "$n" "$v")
  step "scan-$n-$v-bandit" "${ATB[@]}" scan --tool bandit --tree "$tree" \
    --out "$OUT/sarif/$n-$v.bandit.sarif" --data-dir "$DATA"
  step "scan-$n-$v-semgrep" "${ATB[@]}" scan --tool semgrep --tree "$tree" \
    --config rules/semgrep/python-security.yaml --out "$OUT/sarif/$n-$v.semgrep.sarif"
}

scan_java() {
  local n=$1 v=$2 tree; tree=$(src "$n" "$v")
  step "build-$n-$v" "${ATB[@]}" deps resolve --maven-build "$tree" --data-dir "$DATA"
  local b="$DATA/tools/builds/oss-$n-$v"
  step "scan-$n-$v-spotbugs" "${ATB[@]}" scan --tool spotbugs --tree "$b/src" \
    --classes target/classes --aux-jars "$b/jars" \
    --out "$OUT/sarif/$n-$v.spotbugs.sarif" --data-dir "$DATA"
  step "scan-$n-$v-semgrep" "${ATB[@]}" scan --tool semgrep --tree "$tree" \
    --out "$OUT/sarif/$n-$v.semgrep.sarif"
}

scan_go() {
  local n=$1 v=$2 tree; tree=$(src "$n" "$v")
  step "deps-$n-$v" "${ATB[@]}" deps resolve --go "$tree" --data-dir "$DATA"
  step "scan-$n-$v-gosec" "${ATB[@]}" scan --tool gosec --tree "$tree" \
    --out "$OUT/sarif/$n-$v.gosec.sarif" --data-dir "$DATA"
  step "scan-$n-$v-semgrep" "${ATB[@]}" scan --tool semgrep --tree "$tree" \
    --config rules/semgrep/go-security.yaml --out "$OUT/sarif/$n-$v.semgrep.sarif"
}

run_target() {  # name lang base head
  local n=$1 lang=$2 base=$3 head=$4
  for v in "$base" "$head"; do
    step "fetch-$n-$v" "${ATB[@]}" fetch "specs/oss/$n-$v.yaml" --data-dir "$DATA/oss"
    "scan_$lang" "$n" "$v"
    step "scan-$n-$v-trivy" "${ATB[@]}" scan --tool trivy --tree "$(src "$n" "$v")" \
      --out "$OUT/sarif/$n-$v.trivy.sarif" --data-dir "$DATA"
  done
  triage_step "triage-$n-$base" "$OUT/triage-$n-$base.exit" \
    "${ATB[@]}" triage --sarif "$OUT/sarif/$n-$base".*.sarif --repo "$(src "$n" "$base")" \
    --strip-prefix /src --out-dir "$OUT/triage/$n-$base"
  triage_step "triage-$n-$head" "$OUT/triage-$n-$head.exit" \
    "${ATB[@]}" triage --sarif "$OUT/sarif/$n-$head".*.sarif --repo "$(src "$n" "$head")" \
    --strip-prefix /src --baseline "$OUT/triage/$n-$base/triage.json" \
    --fail-on high --out-dir "$OUT/triage/$n-$head"
}

run_target flask python 3.1.0 3.1.3
run_target commons-text java 1.14.0 1.15.0
run_target fzf go 0.70.0 0.75.0
echo "done: $OUT"
