# Sample preregistration (demonstration only)

This file exists so the synthetic sample can show the `--phase test` path. It is not a
real preregistration: the sample's numbers describe an imaginary tool on synthetic code.

- Hypothesis S1: on the sample test split, `fp-rule-prior` has higher Youden J than
  `fp-keep-all` (paired cluster permutation test, Holm-adjusted p < 0.05).
- Hypothesis S2: `fp-feat-lr` exceeds its own null-tool leakage floor by at least 0.1 J.
- Fixed before the sample's test split was scored: methods, parameters, seeds and
  thresholds in `experiments/sample-fp-rule.yaml`.

The SHA-256 of this file is pinned in `experiments/sample-fp-rule.yaml` (`prereg.sha256`);
`atb run --phase test` refuses to run if the file changes.
