# Using `atb triage` in CI and pre-commit

`atb triage` reads SARIF files that your scanners already wrote. It never runs a scanner,
never uploads anything and needs no network. Install it once (`uv tool install
git+https://github.com/ch015/appsec-triage-bench`, or `uvx --from ... atb`).

## Exit codes

| code | meaning |
|---|---|
| 0 | no undecided issue in scope at or above `--fail-on` (or `--fail-on never`, the default) |
| 1 | at least one such issue; their IDs are in `triage.json` → `gate.breaching` |
| 2 | bad input or usage (missing/invalid SARIF, unreadable baseline or decisions file); nothing is written |

Scope (`--fail-scope`): with `--baseline` the default is `new` (only issues that the
baseline did not have), otherwise `all`. Issues with a decision (`--decisions`) and
results the tool itself marked suppressed never count.

## Baselines

A baseline is the `triage.json` of an earlier run, usually the last run on the default
branch. Keep it as a CI artifact or cache, not in the repository. Give `--repo` in every
run: the fingerprints read the flagged source lines, and a baseline made without
`--repo` does not match a run with it (triage warns about this).

What the states mean (`baseline_state`, also SARIF `baselineState`):

- `unchanged`: same fingerprint as a baseline issue (same tool, rule, file and flagged
  line text; the line number may differ).
- `updated`: the same issue, changed: another tool now reports it too, its severity
  changed, or its flagged line was edited (matched by tool, rule and file near the old
  line, allowing for lines inserted above, or as the only such result in the file).
- `new`: no match. `absent` (listed separately): baseline issues with no match now
  (fixed, moved to another file, or no longer reported).

Renaming or moving a file makes its issues `absent` + `new`.

## Decisions

A YAML (or JSON) list. Copy the `fingerprint` from `triage.json`:

```yaml
- fingerprint: atb1:3f9c0d6e2b1a4c5d8e7f6a5b4c3d2e1f
  status: false-positive        # or accepted-risk
  reason: input is an integer parsed above; not reachable as a string
  expires: 2027-06-30           # optional; an expired decision is ignored with a warning
  by: alice                     # optional
```

Decided issues are listed in their own report section and carry a SARIF suppression
(`kind: external`, `status: accepted`) in `triaged.sarif`. With three or more decisions on
one rule, the share of false positives among them also moves the FP likelihood of that
rule's other results (signal `rule-history`).

## GitHub Actions

[docs/examples/github-actions-triage.yml](examples/github-actions-triage.yml) is a
complete workflow: scanners → triage with the cached baseline → fail the pull request on
new high/critical issues → upload the reports as an artifact and `triaged.sarif` to code
scanning → save the new baseline on `main`. Actions are pinned by commit SHA (looked up
2026-12-02). Replace `@v0.3.0` with a commit or tag of this repository that exists.

**Not verified on GitHub.** This workflow has not been run on GitHub by this project. What
was checked: the YAML parses; `triaged.sarif` passes the OASIS SARIF 2.1.0 schema and
the upload constraints GitHub documents (relative paths, a location and start line on
every result, rule references, per-file limits; `atb triage` checks these on every run).
Whether GitHub shows the alerts as intended was not observed.

## pre-commit

The repository has a [`.pre-commit-hooks.yaml`](../.pre-commit-hooks.yaml) with the hook
`atb-triage`. It reads SARIF files that exist when the hook runs; run your scanner first
(another hook, a Makefile target) or check against the last scan:

```yaml
# .pre-commit-config.yaml in your project
repos:
  - repo: https://github.com/ch015/appsec-triage-bench
    rev: <commit or tag>
    hooks:
      - id: atb-triage
        args: [--sarif, .atb/bandit.sarif, --repo, ., --baseline, .atb/baseline.json,
               --fail-on, high, --out-dir, .atb/out, -q]
```

Verified locally (2026-12-02, pre-commit 4.3.0): a throw-away git repository with
Flask 3.1.3's sources and a real Bandit SARIF; `pre-commit run --all-files` installed the
hook from a local clone and failed with exit 1 at `--fail-on medium` and passed at
`--fail-on critical`. See docs/real-world-validation.md.

## Other CI systems

Any CI that can run a shell step works the same way: run the scanners, run `atb triage`
with the previous `triage.json` as `--baseline`, keep `atb-out/` as an artifact, and use
the exit code as the gate.
