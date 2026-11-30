# Annotation guide (v0.2 draft) — status: NOT STARTED

No human label exists in this repository yet. This guide, the sheet generator and the
agreement calculator are ready; the annotation itself must be done by two people
working independently. Nothing in the code invents labels.

## What is annotated

1. **T3 weak/strong gold check** (DESIGN §5.3): a stratified sample of findings from a run
   (`atb annotate sample`). Each item: is the finding a true positive (the reported
   weakness is real at the reported place), a false positive, or uncertain?
2. **T1 pair check** (DESIGN §5.2a, v0.4 for real OSS): for candidate finding pairs, do the
   two findings describe the same problem? (Sheet format to be added with v0.4.)

## Procedure

1. Make the sheet from a finished run (dev phase is enough; the sheet hides gold):

   ```bash
   uv run atb annotate sample results/<run_id> --out annotations/round1/sheet.csv --n 100
   ```

   This writes `sheet.csv` (labels empty), `files/` (sanitised copies of the sampled cases)
   and `sheet.key.json` (gold and test-case names). Run it from the directory and with the
   `--data-dir` that the run used.
   **Do not open the key file before both annotators finish.**
2. Copy `sheet.csv` to `sheet.A.csv` and `sheet.B.csv`; each annotator fills only their copy.
3. For each item, open the file named in `file` (relative to the sheet: the generator
   copies the **sanitised** version of each sampled case into `files/`, the same view the
   triage methods get; lines are preserved, so `start_line` is correct). Read the whole
   method and set `label` to `TP`, `FP` or `uncertain`. Do not open the original dataset
   files: their names and comments reveal the answer. Fill `annotator` (a pseudonym), `minutes` and, for `uncertain`, `notes`.
   - TP: untrusted input can reach the reported sink at that place without effective
     neutralisation, or the reported API misuse (weak algorithm, insecure flag) is real.
   - FP: the value at the sink is constant, sanitised, or the dangerous branch cannot run.
   - Do not run the code, do not write exploits, do not look things up in benchmark
     answer files.
4. Compute agreement:

   ```bash
   uv run atb annotate agreement annotations/round1/sheet.A.csv annotations/round1/sheet.B.csv
   ```

   Target Cohen's kappa ≥ 0.7 (DESIGN §5.3). Resolve disagreements in a joint session and
   record the resolution and its reason in a third column set (`sheet.resolved.csv`).
5. Only then compare with `sheet.key.json` to estimate the error rate of the automatic gold.

## Data handling

Annotation sheets refer to dataset files by path and line; they contain no code. Keep
filled sheets in `annotations/` (git-ignored until the publication policy of DESIGN
§4.5 is decided).
