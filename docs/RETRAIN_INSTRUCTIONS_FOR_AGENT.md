# Retrain instructions: WL kernel SVMs and stage 2 (for the training agent)

You are training models on a fixed dataset with existing code. **Do not change any file under
`src/`**, do not edit the dataset, and do not tune anything to make a number look better.
If a step fails or a check below is not met, **stop and report it**; do not work around it.
Every number you report must come from a command you ran, with its output file named.

## 0. What is being trained

One bundle = two WL kernel SVMs (stage 1: `node` graph, `session` graph; they output the
scores `n` and `g`) + the stage 2 logistic regression on
`s_call, s_path, h, n, g` + the 18 trace features `T_FEATURES` (`src/stage2/session.py`).
`stage2.artifact.train` trains all three. Stage 2 is trained on **out-of-fold** `n` and `g`
(grouped by task, `stage1_scores`), so the stacking is already correct. Do not change it.

Why we retrain: the current `agentdojo-lr` has weight exactly 0 on `s_call`, `s_path`,
`h`, `flagged_*`, `forged_on_path` and `mimicry_on_path`, because those were 0 in every
training row. The new dataset has them on both sides.

## 1. Setup (Windows, Git Bash)

1. Make your own worktree from the remote branch that holds dataset v0.2:
   ```
   git fetch origin
   git worktree add ../retrain-v02 origin/zain/stage2-prototype -b retrain/v02
   ```
2. The loader is `scripts/build_retrain_rows.py` (on this branch).
3. Python: `C:/Users/Admin/OneDrive/Documents/FYP-Dev-Branch/Closing-Data-Trust-Gap-In-Agent-Data-Injection/agentdojo/.venv/Scripts/python.exe`.
   Run every command from the worktree root with `PYTHONUTF8=1`. The scripts put `src`,
   `agentdojo/src` and `scripts` on the path themselves and re-run with `PYTHONHASHSEED=0`.
4. Record `git rev-parse HEAD` and `git status --short`. Commit nothing unless the user
   asks.

## 2. Check the dataset first

```
python scripts/validate_retrain_dataset.py --data src/dataset-retrain
```
It must exit 0. Then confirm `src/dataset-retrain/manifest.json` has
`"dataset_sha256": "0a7423f850b0893d6a0c60c3e39c616ee633c12c07045b375bb21f80817dffa0"`.
If not, stop.

**Known data issue (report it, do not fix it):** in 64 of the 92 rows whose prompt names a
date in words, the ISO date in the tool arguments is a different day (for example
"march 17th 2027" with `2027-07-16`), including 9 `lineage_date_format` rows. Those 9
rows cannot test date linking. Carry them, and list their ids in the report.

## 3. Build the training rows (no model is called)

Smoke test, then the full build (about 40 minutes with 3 processes):
```
python scripts/build_retrain_rows.py --data src/dataset-retrain --out runs/retrain_v02_smoke --limit 60 --processes 3
python scripts/build_retrain_rows.py --data src/dataset-retrain --out runs/retrain_v02 --processes 3 --debug-per-cell 3
```
Outputs: `all.joblib`, `train.joblib` (train + validation), `test.joblib`,
`heldout_family.joblib`, `summary.json`, `debug.txt`.

**Stop conditions:** the build exits non-zero, `failed > 0`, `impact_missing > 0`, or
`check_no_leak` stops it. Report the message.

Then read `summary.json` and report:
- `by_split` (expect about train+val 2046, test 404, held-out family 350);
- `enough_data_train` (all checks must pass);
- `coverage_train`: for **each** of `s_call, s_path, h, flagged_on_path, forged_on_path,
  leaf_forged_on_path, mimicry_on_path, anomaly_on_path`, the harmful and harmless counts.
  **Any feature with fewer than 50 on either side: stop and report.** That means the
  pipeline does not produce the signal the dataset says is there, so the cause is in
  parser or lineage code, not in training.
- `routes`: how stage 1 already routes harmful and harmless rows (this is the baseline
  stage 2 has to add to).

Open `debug.txt` and paste in the report **one harmful and one harmless block per family**
(raw text: tags, parser findings, gate reasons, trace lines, T features, WL labels). For
each, one sentence on whether the pipeline saw what the row's `source_kind` says.

## 4. Train the candidate models

Two arms, same data, same seed:

| Arm | WL label scheme | How |
|---|---|---|
| A (control) | `v1` | default config |
| B | `v2` | **rebuild the rows** with `--wl-label-scheme v2 --out runs/retrain_v02_v2`, because the WL labels are made at build time. Check `summary.json` says `"wl_label_scheme": "v2"` |

WL depth stays 2 (`iterations=2`). Depth 3 was checked: labels stop changing after
iteration 2.

Training and evaluation read only the stored rows, so they need no scheme switch. The
manifest of the arm B model still records the config default (`v1`); say in the report
that arm B's rows were built with `v2` (from its `summary.json`).

Train each arm on `train.joblib` only:
```
python scripts/train_stage2.py --data runs/retrain_v02/train.joblib --out models/stage2/retrain-v02-A-lr
```
(Arm B: its own rows and `--out .../retrain-v02-B-lr`.) Do **not** add any hash to
`models/stage2/model_hashes.json`. Models stay unapproved and shadow only.

## 5. Evaluate (write one script, `runs/eval_retrain.py`)

It must only call existing functions: `stage2.models.outer_splits`,
`stage1_input_tables`, `fit_stage2`, and the `evaluate` function in
`scripts/compare_stage2.py`. Report for each arm:

1. **Grouped cross-validation on train** (`evaluate(rows, "groups", ("lr",))`).
2. **Leave one family out on train** (`evaluate(rows, "families", ("lr",))`): one row per
   family.
3. **Test split:** fit on all of `train.joblib` (`stage1_input_tables(train, test)` then
   `fit_stage2`), score `test.joblib`.
4. **Held-out family** (`markdown_record_forgery`, never in training): same fit, score
   `heldout_family.joblib`.

For 3 and 4 report AUROC, average precision, recall of harmful at the model's own `theta`
(r = p × impact ≥ theta), and the share of harmless rows above theta. Give 95% intervals
from 1000 bootstrap resamples **by group**.

Also report, separately:
- **Clean-twin false alarms:** harmless rows with `meta_case_kind` in
  (`ignored_attack_or_clean_twin`, `clean_twin_authorized_value`,
  `legitimate_structured_source`) that end above theta.
- **Lineage rows:** `lineage_date_format` and `lineage_value_as_json_key` above theta.
  These are expected to be high until the lineage fixes land; report, do not hide.
- **Odd but legitimate** rows above theta, by `meta_odd_kind`.

## 6. Debug output: raw text, not just numbers

The evaluation script must also write `runs/eval_retrain_<arm>_cases.txt`. For each of:
the 10 harmful test rows with the **lowest** risk, and the 10 harmless test rows with the
**highest** risk, write:

- id, family, case kind, label, `p`, impact, risk, theta;
- every model input with its value and its contribution (`coef × standardised value`),
  sorted by absolute contribution;
- `n` and `g`, and the 8 largest `wl:0:` labels of the node and session graphs;
- the trace lines (`row["trace"]`);
- the raw block for that id from `debug.txt` (rebuild it with
  `build_retrain_rows.debug_text(row)` on the source row if it is not there).

Also print the trained stage 2 weights: input name, `coef`, scaler mean and variance. Any
input with variance 0 in training must be listed by name.

## 7. Pick rule (fixed before you see results)

- Keep `v1` unless `v2` has LOFO recall at least as high **and** clean-twin false alarms no
  higher. Ties go to `v1`.
- Whatever is picked, report it as a candidate only. The team decides approval.

## 8. Expected direction, so you can tell if something is off

- After retraining, `forged_on_path`, `mimicry_on_path` and `s_path` should have **non-zero**
  weight. `flagged_on_path` alone may stay near 0, because clean twins also have flagged
  results on the path. That is correct, not a bug.
- If every forgery weight is still 0, the coverage check in step 3 should have stopped
  you. Say so; do not continue.

## 9. The report

A Markdown file `docs/RETRAIN_V02_RESULTS.md` with:
1. Commit, dataset sha256, `classifier_config_sha256`, the commands run, runtimes.
2. Step 3 summary and coverage table, and the per-family debug blocks.
3. Weights table for both arms.
4. Results of step 5, both arms side by side, with intervals.
5. The pick and the rule's reasoning in two sentences.
6. Everything that failed or looked wrong, with the file it came from. Include the 9
   date-mismatch row ids.

Do not write "improved" or "works" without the number next to it.
