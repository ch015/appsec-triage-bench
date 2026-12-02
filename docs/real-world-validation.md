# Real-world validation of `atb triage` (v0.3)

What was run: three public open-source projects in three languages, each at **two
pinned commits**, scanned with real tools in local containers, then triaged. The older
commit was triaged alone; the newer one with `--baseline` = the older `triage.json`
and `--fail-on high`. Everything is reproducible with one command:

```bash
scripts/real_world_validation.sh OUT_DIR [DATA_DIR]   # resumable; logs in OUT_DIR/logs
```

The source archives are pinned by commit and by archive, file and tree SHA-256
(`specs/oss/*.yaml`). They are downloaded into `DATA_DIR/oss/` and never committed. The
tools are the pinned ones of `specs/tools/` (versions below). Nothing here was sent to the
projects or to any other service. Scans ran with `--network none`. Network was used only
to download the sources, the tools, the Trivy DB, Maven dependencies for the Java build
and Go modules for gosec.

**Run:** 2026-12-02/03 on the development machine (macOS, Apple silicon; Rancher Desktop
moby VM, arm64). The release check re-ran the script from a fresh clone (2026-12-03,
README "검증 기록") and got the same numbers in every row below. Trivy DB `UpdatedAt` 2026-12-02T12:55:38Z (SCA results
depend on the DB date).

## Targets and tools

| project | language | licence | base → head (commit) | SAST | SCA |
|---|---|---|---|---|---|
| [pallets/flask](https://github.com/pallets/flask) | Python | BSD-3-Clause | 3.1.0 `ab81496` → 3.1.3 `22d9247` | Bandit 1.9.4; Semgrep CE 1.186.0 + own Python rules | Trivy 0.77.0 |
| [apache/commons-text](https://github.com/apache/commons-text) | Java | Apache-2.0 | 1.14.0 `0a343ae` → 1.15.0 `04e9374` | SpotBugs 4.10.5 + Find Security Bugs 1.14.0 (after `mvn compile`); Semgrep CE + own Java rules | Trivy 0.77.0 |
| [junegunn/fzf](https://github.com/junegunn/fzf) | Go | MIT | v0.70.0 `eacef5e` → v0.75.0 `c7bf2b8` | gosec 2.30.0; Semgrep CE + own Go rules | Trivy 0.77.0 |

## Results

| project @ head | results per tool | issues | merged | multi-tool issues | vs base: new / unchanged / updated / absent | gate `--fail-on high` (new) |
|---|---|---|---|---|---|---|
| flask 3.1.3 | Bandit 1,033 · Semgrep 3 · Trivy 17 | 1,049 | 4 | 3 | 13 / 1,024 / 12 / 6 | **exit 1** (1 issue) |
| commons-text 1.15.0 | SpotBugs 12 · Semgrep 0 · Trivy 0 | 12 | 0 | 0 | 2 / 9 / 1 / 1 | exit 0 |
| fzf v0.75.0 | gosec 133 · Semgrep 29 · Trivy 3 | 144 | 21 | 21 | 22 / 121 / 1 / 4 | **exit 1** (4 issues) |

At base: flask 3.1.0 had 1,046 results → 1,042 issues; commons-text 1.14.0 11 → 11; fzf
v0.70.0 142 → 126. Every result's file resolved inside the checkout (`path_status: ok`,
SpotBugs' package-relative paths included). Every SAST result got a line-text
fingerprint. `triaged.sarif` passed the OASIS SARIF 2.1.0 schema (0 errors) and
GitHub's documented upload checks for all six runs.

Time per step (seconds, wall clock): Bandit 5, Semgrep 4–9, Trivy ≤ 1, gosec 11–13,
SpotBugs 12–13 (plus the Maven build: 68 and 49), triage < 1 for each run. One-time
installs: gosec build 136, Bandit 5, Trivy DB download 146 (first time).

### What the output looks like (excerpts)

fzf v0.75.0, `report.md` (first rows of "Top issues"):

```
| I00001 | high 80.1 | 0.06 | unchanged | Trivy | CVE-2026-56852 | go.mod:1 | Trivy security-severity 8; fixed in 0.39.0; FP: a tool reports high confidence |
| I00003 | high 75.8 | 0.09 | unchanged | Semgrep OSS, gosec | G703 | src/options.go:3919 | gosec severity HIGH; reported by 2 tools; ... |
| I00004 | high 75.8 | 0.09 | new | Semgrep OSS, gosec | G702 | src/tmux.go:206 | gosec severity HIGH; reported by 2 tools; ... |
```

flask 3.1.3: the gate fails on one new high issue, CVE-2026-28684 (python-dotenv 1.2.1)
in `uv.lock`. Flask replaced `requirements/*.txt` with `uv.lock` between the two tags, so
the dependency CVEs of the old files are `absent` and those of the lock file `new`. Two
cross-tool issues merge Bandit B307/B102 with the own Semgrep `eval` rule at
`src/flask/cli.py:1031` and `src/flask/config.py:209`. They merge only because triage
reads Bandit's CWE-78 for `eval` as CWE-94 (docs/triage.md). Of 1,033 Bandit results,
1,004 are B101 (`assert`): 961 are in `tests/` and 37 more in example code. Those 998
get the test-code or example-code signal (FP likelihood 0.54). All 1,004 end up `low`.

commons-text 1.15.0: `XmlStringLookup` was rewritten. SpotBugs' XPATH_INJECTION moved from
line 105 to 142 and is `updated` (the only result of that rule in the file before and
after). XXE_DOCUMENT at line 137 is `new`. PATH_TRAVERSAL_IN moved to a new class
`PathFence` and shows as `absent` in the old file and `new` in the new one (a move to
another file is not tracked).

## pre-commit

The hook in `.pre-commit-hooks.yaml` was run for real with pre-commit 4.3.0 on
2026-12-02. The setup was a throw-away git repository holding Flask 3.1.3's `src/` and
the Bandit SARIF from the run above (1,033 results), with this repository installed from
a local clone at a pinned commit (`rev:`) and the hook arguments `--sarif
.atb/bandit.sarif --repo . --out-dir .atb/out -q`. With `--fail-on medium` the hook
failed (exit 1); with `--fail-on critical` it passed (exit 0). pre-commit installed atb
into its own environment; the hook used no network after that.

## What this does and does not show

- **Shown:** the pipeline works end to end on real projects and real tool output in three
  languages, with five tool formats (Bandit, Semgrep, SpotBugs, gosec, Trivy). It finds
  and merges cross-tool duplicates on real code (21 on fzf, 3 on Flask). It tracks issues
  across real commits, including moved and edited lines. It gates CI with the documented
  exit codes and writes SARIF that passes the schema and GitHub's upload checks.
- **Not shown:** whether the priorities and FP likelihoods are *right* on these projects.
  Nobody reviewed the results for exploitability. Human judgement is out of scope for
  this project's automation (docs/annotation-guide.md). On benchmark data with ground
  truth, the FP likelihood without a team's own decisions is no better than chance
  (docs/triage.md).
- **SCA caveat:** Trivy ran offline (`--offline-scan`, no Maven Central lookups). A
  verbose run showed it analysed commons-text's `pom.xml` and found 0. Dependency
  versions that only resolve through remote POMs are not seen offline, so this `0` is not
  evidence that the project's dependencies are free of known vulnerabilities.
- **Own rules:** the Python and Go Semgrep rules were written for this release (MIT) and
  are small. On commons-text the own Java rules (written for servlets) found nothing.
- **Disclosure:** the high-priority items are public CVEs in pinned dependencies,
  and gosec/SpotBugs patterns where the projects run user-configured commands or
  lookups by design. No result was judged to be an unknown vulnerability. That needs
  a person; SECURITY.md says how such a case would be reported.
- CodeQL was not used here (its results stay in the local tier, DESIGN §4.5). GitHub code
  scanning upload was not exercised (docs/ci.md).
