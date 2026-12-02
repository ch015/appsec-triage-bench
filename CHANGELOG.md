# Changelog

All notable changes. Versions follow the roadmap in DESIGN.md §13. Dates are commit
dates; tags are created by the maintainer when publishing.

## 0.3.0 — 2026-12-03

First version meant for use on your own code.

### Added
- **`atb triage`**: SARIF 2.1.0 from any number of tools in; issues out.
  - De-duplication within and across tools: mutual nearest results in the same file
    with the same CWE family; SCA by vulnerability, package and manifest.
  - Baseline comparison against an earlier `triage.json`: `new` / `unchanged` /
    `updated` / `absent`, with line-text fingerprints that survive inserted lines.
  - Priority (0–100) and false-positive likelihood (0–1), both with the list of signals
    that produced them; optional CISA KEV catalog; a decisions file
    (`false-positive` / `accepted-risk`, reason, expiry) whose per-rule history feeds
    the FP likelihood.
  - Outputs: `triage.json` (JSON Schema `atb-triage/1`), `report.md`, a single-file
    `report.html` without scripts, `triaged.sarif` checked against GitHub's upload
    constraints (and the OASIS schema with `--sarif-schema`).
  - Exit codes for CI: 0 pass, 1 gate (`--fail-on`), 2 bad input.
- pre-commit hook (`.pre-commit-hooks.yaml`), GitHub Actions example
  (`docs/examples/github-actions-triage.yml`), docs/ci.md, docs/triage.md.
- Tool adapters, all pinned and run with `--network none`: Bandit 1.9.4 (hash-locked
  install), SpotBugs 4.10.5 + Find Security Bugs 1.14.0 (javac or Maven build first),
  gosec 2.30.0 (built with `go install`), Trivy 0.77.0 (offline DB). `atb scan --tree`
  scans any directory; Semgrep accepts a local `--config`.
- Own Semgrep rules for Python and Go (MIT) with `semgrep --test` cases.
- OWASP BenchmarkPython 0.1 as a second benchmark dataset (Python sanitiser with a lexer
  that handles PEP 701 f-strings); per-tool rule → CWE tables in CWE maps.
- Experiments `v0.3-bandit-python-fp` and `v0.3-spotbugs-java-fp` (real tool output).
- Real-world validation on Flask, Apache Commons Text and fzf at two pinned commits each
  (`specs/oss/`, `scripts/real_world_validation.sh`, docs/real-world-validation.md).
- `scripts/triage_throughput.py` and `scripts/eval_triage_scores.py`.
- The wheel ships `specs/tools` and `rules`, so `uv tool install` users can run
  `atb tools fetch` and `atb scan --tree`; `ATB_DATA_DIR` moves tool installs elsewhere.
- `ATB_SCAN_TIMEOUT_S` overrides the 30-minute per-scan limit.
- CHANGELOG.md; SECURITY.md now asks for GitHub private vulnerability reporting.

### Fixed before release (independent review of v0.3)
- With a baseline, the gate also counts issues matched only by line proximity and issues
  whose priority bucket rose. Before, a new finding could pass as `updated` (V-01).
- The CI step that runs `atb triage` on committed real output was described but missing;
  it now exists (V-02).
- Malformed SARIF structures are input errors (exit 2); unexpected errors exit 3, never 1.
- Ruff `S###` and Bandit `B###` results on the same line merge; tools without CWE get a
  warning; Ruff's uniform level and `problem.severity` are not used as a severity.
- Files moved to another directory keep their issues (`updated`, "moved from").
- `report.md` shows the sign of each FP signal.
- `constraints.txt` (from uv.lock, checked in CI) for `uv tool install --constraints`;
  the Actions example pins atb by commit.
- `.gz` input is read with a size bound; `triage.json` drops the checkout's absolute path.
- `atb scan --tool semgrep --tree` uses all own rules by default, accepts
  `--config java|python|go` and warns when it scanned 0 files.
- `atb run` / `atb t1 run` follow `ATB_DATA_DIR`.

### Changed
- README starts with "내 데이터로 5분 안에 써 보기"; the benchmark follows.
- SARIF rule lookup builds its id map once per run (inputs with thousands of rules were
  quadratic).

### Known limitations
- The FP likelihood does not separate real from false findings on OWASP Benchmark without
  a team's own decisions (AUC ≈ 0.5); see docs/triage.md.
- No human labels; no real LLM results; the composite T1 set is still the sanity check
  (v0.2 review m-08); GitHub code scanning upload and the Actions example were not run on
  GitHub.

## 0.2.0 — 2026-11-30

Real SAST scans (Semgrep CE with own rules; CodeQL in the local tier) on OWASP
BenchmarkJava; T1 de-duplication on constructed ground truth; T2 ranking baselines; LLM
triage behind a provider interface (mock only); annotation tooling. Review fixes: scan
provenance checks, run-wide local tier, cumulative LLM budget.

## 0.1.0 — 2026-11-29

SARIF normalisation, pinned dataset fetch, line-preserving sanitiser, template-group
split, T3 rule and statistical baselines, deterministic scorer, offline CI.
