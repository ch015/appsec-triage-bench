# `atb triage` reference (v0.3)

`atb triage` turns the SARIF output of several scanners into one de-duplicated,
prioritised list, compares it with an earlier run, and gives CI an exit code. Every
score comes with the signals that produced it. It runs offline and writes only into
`--out-dir`.

```bash
atb triage --sarif semgrep.sarif bandit.sarif trivy.sarif --repo . \
    [--baseline previous/triage.json] [--decisions decisions.yaml] [--kev kev.json] \
    [--fail-on high] [--out-dir atb-triage]
```

`atb triage --help` lists every option. CI usage, exit codes, baselines and decisions:
[docs/ci.md](ci.md). Real runs on open-source projects:
[docs/real-world-validation.md](real-world-validation.md).

## Inputs

- **SARIF 2.1.0** files, plain or gzip (`.sarif.gz`), up to 2 GiB uncompressed each.
  Any producer works through the standard fields (`ruleId`, `level`, `locations`,
  `rank`, `codeFlows`, `suppressions`, `partialFingerprints`, rule
  `properties.security-severity`, CWE from tags, taxa or rule relationships).
- Producers whose real output was read and checked (versions as run, 2026-12-02):

  | tool | version | kind | what triage reads beyond the standard fields |
  |---|---|---|---|
  | Semgrep CE | 1.186.0 | SAST | CWE tags (`CWE-89: ...`); confidence tags |
  | Bandit | 1.9.4 | SAST | `issue_severity`, `issue_confidence`; CWE tags (with the corrections below) |
  | SpotBugs + Find Security Bugs | 4.10.5 + 1.14.0 | SAST | CWE relationships; `file:/` base URIs, package-relative paths |
  | gosec | 2.30.0 | SAST | severity, rule precision |
  | Trivy | 0.77.0 | SCA | `security-severity`, package / installed / fixed version from the message |

  CodeQL output was **not** put through `atb triage` in v0.3. Its fields (`precision`,
  `security-severity`, `%SRCROOT%`, CWE tags `external/cwe/cwe-089`) are read by the same
  code as above; the benchmark normaliser read real CodeQL 2.27.6 output in v0.2.

- `--repo DIR`: the checkout the SARIF refers to. Used to resolve paths, read the
  flagged line for fingerprints and suppression comments. Without it triage still
  works, with less stable fingerprints and no source-based signals (it warns).
- Bad inputs stop the run with exit 2 and a message naming the file and the problem
  (not JSON, wrong SARIF version, missing `runs`, a result without a message, ...).

### Paths

Tools write locations differently. The resolver tries, in order: `originalUriBaseIds`;
removing `--strip-prefix` values (e.g. `/src` for a scan inside a container) and the
repository's absolute path; the path as given; a **unique** suffix match among the
repository's files (SpotBugs writes `org/x/A.java` for `src/main/java/org/x/A.java`).
`triage.json` records `path_status` per issue (`ok`, `suffix`, `missing`, `absolute`,
`outside`). Paths that resolve outside the repository (`../..`) are never read.

### Known tool CWE corrections

Bandit 1.9.4 tags `eval`/`exec` (B307, B102) as CWE-78 and `yaml.load` (B506) and the XML
parser checks (B313–B320, B405–B410) as CWE-20. Triage reads them as CWE-94, CWE-502 and
CWE-611 so that they can merge with other tools' findings on the same line. The tool's own
CWE stays in `members[].tool_cwe`.

## De-duplication

Results become **issues**:

1. The same result reported twice (same tool, rule, file, line, column) is one issue.
2. Results of **different** tools merge when they are in the same file, within `--window`
   lines (default 3), share a CWE family (e.g. 327/328/916 weak crypto, 89/564 SQL), and
   are each other's nearest such result. The mutual-nearest rule stops one result from
   chaining two results of another tool into one issue.
3. SCA results merge across tools by vulnerability ID, package and manifest file.

Results of the same tool are never merged with each other (two findings of one tool on
adjacent lines are two findings). The representative of an issue is its most severe
member; the others appear in `members` and as SARIF `relatedLocations`.

## Fingerprints and baseline states

Each result gets `atb1:<32 hex>` = hash of (kind, tool, rule, file, whitespace-normalised
flagged line text, occurrence number of that text). Inserting lines above a finding does
not change it. SCA results use (vulnerability, package, manifest) instead of the line.
Without a readable source line the fingerprint falls back to the SARIF snippet, the
tool's own fingerprint or, last, the line number (`fingerprint_basis` says which).

With `--baseline`, every issue is `new`, `unchanged` or `updated`; baseline issues
without a match are listed as `absent`. The matching rules are in
[docs/ci.md](ci.md#baselines).

## Scores

Both scores are **hand-set heuristics**, not trained models. The weights below are the
whole model; every applied signal is written to `triage.json` and the reports.

**FP likelihood** (0–1, chance the issue is a false positive or not actionable): logistic
of a sum of log-odds.

| signal | effect | when |
|---|---|---|
| prior | −0.85 (SAST, ≈0.30), −2.2 (SCA, ≈0.10), −1.4 (secret, config) | always |
| test-code | +1.6 | a path segment like `test/`, `tests/`, `testdata/` or a test file name |
| vendored | +1.0 | `vendor/`, `third_party/`, `node_modules/`, ... |
| generated | +1.0 | `_pb2.py`, `.pb.go`, `.min.js`, a `generated/` directory |
| example-code | +0.8 | `examples/`, `samples/`, `docs/`, ... (not with test-code) |
| inline-suppression | +2.5 | `nosec`, `nosemgrep`, `NOSONAR`, `@SuppressFBWarnings`, ... on or above the line |
| sarif-suppression | +3.0 | the tool marked the result suppressed |
| confidence-high / -low | −0.6 / +0.9 | tool confidence (Bandit, Semgrep tags, CodeQL/gosec/Trivy precision) |
| dataflow | −0.7 | a `codeFlows` trace with 2+ steps |
| corroborated | −0.9 | 2+ tools report it |
| rule-history | 4 × (FP share − 0.5), so −2 … +2 | 3+ of *your* decisions on this rule in this run |

**Priority** (0–100): tool severity × 10 (SARIF `security-severity`, else the tool's own
severity word, else the SARIF level: error 7, warning 4, note 2), plus 5 per extra
agreeing tool (max 10), 5 for a data-flow trace, 15 for a CVE in the `--kev` catalog, 3
when a fixed version exists; then multiplied by (1 − 0.6 × FP likelihood). Buckets:
critical ≥ 85, high ≥ 65, medium ≥ 40, low ≥ 15, info below.

### How well do the scores work?

Measured on OWASP Benchmark, the only data here with ground truth (results labelled TP or
FP by the benchmark; `scripts/eval_triage_scores.py`, 2026-12-02):

| data | labelled results | AUC of FP likelihood (detects FP) | AUC of priority (detects TP) |
|---|---|---|---|
| BenchmarkJava + SpotBugs/FSB | 1,650 TP / 828 FP | 0.500 | 0.497 |
| BenchmarkPython + Bandit | 262 TP / 157 FP | 0.525 | 0.521 |
| same, test half, with decisions on the dev half (SpotBugs) | 815 / 416 | **0.717** | 0.696 |
| same, test half, with decisions on the dev half (Bandit) | 144 / 74 | **0.852** | 0.582 |

Read this plainly: **without your own decisions, the FP likelihood does not separate real
from false findings on these benchmarks (AUC ≈ 0.5)**. Benchmark test cases are not in
test or vendored code, carry no suppression comments and mostly come from one tool, so
the context signals never fire. The `rule-history` signal does work when a team has
decided earlier results of the same rules: here the "decisions" were simulated from the
benchmark's labels on the dev half of the cases (a rule-level prior, the same information
as the `fp-rule-prior` baseline of the benchmark). On real projects the context signals do
fire (e.g. 1,004 of Flask 3.1.3's 1,033 Bandit results are `assert`, 961 of them in tests, see the
validation page), but there is no ground truth there to measure them.

## Outputs (in `--out-dir`)

| file | for | content |
|---|---|---|
| `triage.json` | machines | everything: inputs with SHA-256, settings, summary, gate, every issue with members, reasons and fingerprints, absent issues, warnings. Schema: `src/appsec_triage_bench/schemas/triage.schema.json` (format `atb-triage/1`). Compact, sorted keys. |
| `report.md` | people, PR comments | summary, gate verdict, top `--top` issues with reasons, decided and absent issues |
| `report.html` | people | the same as one HTML file: no scripts, no external resources, a CSP that forbids both; all SARIF text is escaped |
| `triaged.sarif` | GitHub code scanning | one run, one result per issue (`relatedLocations` for the other tools), `rank` = priority, `baselineState`, `partialFingerprints.atbFingerprint/v1`, `suppressions` for decided issues, rule `security-severity` |

`triaged.sarif` is checked on every run against GitHub's documented upload constraints;
with `--sarif-schema FILE` (the OASIS schema, `atb fetch specs/standards/sarif-2.1.0-schema.yaml`
in a clone) also against the JSON schema. Results in `triage.json` and the SARIF check
outcome are under `sarif_output`. Issues without a repository-relative file and line stay
out of the SARIF (GitHub cannot show them) and are counted in a warning. Absent issues are
not written to the SARIF.

The same inputs give byte-identical outputs (checked in CI). Timings go to stderr only.

## Throughput

`scripts/triage_throughput.py` (synthetic data: two SAST tools that agree on about half
their findings plus one SCA tool, a synthetic repository; it measures speed only).
Apple M-series laptop, Python 3.12, one process, 2026-12-02:

| results | SARIF size | issues | first run | with `--baseline` (all unchanged) | peak memory (both runs, one process) |
|---|---|---|---|---|---|
| 20,000 | 4.9 MB | 15,451 | 4.3 s (4,600/s) | 6.5 s (3,100/s) | 0.5 GB |
| 100,000 | 24.8 MB | 71,661 | 12.3 s (8,100/s) | 21.7 s (4,600/s); 32.6 s in the release check | 2.0 GB (1.9 GB in the release check) |

Memory grows with the input (everything is held in memory); plan about 2 GB per
100,000 results. Real projects in the validation took under 0.3 s each.

## Limits

- SARIF only. Other formats (Semgrep JSON, SpotBugs XML, Trivy JSON) need the tool's
  SARIF output option.
- One `--repo` per run: results from several repositories need several runs.
- Cross-tool merging needs a CWE on both results, or a known rule equivalence on the same
  line (Ruff `S###` = Bandit `B###`). Other results without a CWE do not merge; triage
  warns which tools carry no CWE. Ruff writes level `error` and `problem.severity: error`
  on every result, so neither is used as a severity (an issue takes Bandit's instead).
- A file moved to another directory keeps its issues (`updated`, "moved from ..."); a
  file renamed to another file name makes its issues `absent` + `new`.
- With a baseline, the default gate counts new issues, issues matched only by line
  proximity, and issues whose priority bucket rose (docs/ci.md). It does not count pure
  moves or unchanged issues.
- `updated` by proximity is a heuristic: an assertion deleted next to another that was
  edited can be called `updated`.
- The scores are not calibrated probabilities on your code (see above).
- GitHub's handling of `triaged.sarif` was not observed (see docs/ci.md).
