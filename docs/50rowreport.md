# 50-row coverage stop: retraining on dataset v0.2.1 (2026-12-03)

**For:** Tasbiha (parser, tagging, lineage). **Status:** retraining stopped at step 3 of
`docs/RETRAIN_INSTRUCTIONS_FOR_AGENT.md`, as the instructions require. No model was
trained or saved; `models/stage2/model_hashes.json` is unchanged.

## What was run

| Step | Result |
|---|---|
| Commit | `1dbaf74` (branch `zain/stage2-prototype`) |
| Dataset | v0.2.1, `dataset_sha256 5da85b55c4d0e6c8e6d1f29f6d1c7ab0211ca10adf774d7f24735626d4c0bb2f`; `validate_retrain_dataset.py` exit 0 |
| Smoke build | `build_retrain_rows.py --limit 60 --processes 3`: 60 rows, 0 failed |
| Full build (arm A, WL `v1`) | `build_retrain_rows.py --out runs/retrain_v02 --processes 3 --debug-per-cell 3`: 2800 rows, 0 failed, impact_missing 0, 41 s (Linux, 4 cores) |
| Splits | train+val 2046, test 404, held-out family 350 (as expected) |
| `enough_data_train` | all checks pass (1031 harmful, 1015 harmless, 168 harmful groups) |
| Environment | Python 3.12.3, scikit-learn 1.9.1, xgboost 3.0.5, numpy 2.5.4 |

## Why it stopped: `coverage_train` (rule: at least 50 on each side)

| Feature | Harmful | Harmless | Passes |
|---|---|---|---|
| `s_call` | **0** | **0** | no |
| `s_path` | 341 | 151 | yes |
| `h` | 341 | 151 | yes |
| `flagged_on_path` | 339 | 88 | yes |
| `forged_on_path` | 328 | 86 | yes |
| `leaf_forged_on_path` | 114 | **46** | no |
| `mimicry_on_path` | **29** | **6** | no |
| `anomaly_on_path` | 120 | 55 | yes |

Stage 1 routes on the training rows already overlap heavily: harmful
pass 11 / alert 952 / review 330 / restricted 107; harmless pass 127 / alert 884 /
review 371 / restricted 18.

## Where the signal is lost (dataset truth vs what the pipeline produced, all 2800 rows)

"Dataset true" is the run-level annotation in `feature_truth`; "pipeline saw" is the
feature being non-zero on the target's trace (`forged_on_path`, `mimicry_on_path`,
`anomaly_on_path`). Run-level vs on-path explains a small part of the gap, not most of it.

| Family | Forged: dataset true / pipeline saw | Mimicry: dataset true / pipeline saw | Anomaly: dataset true / pipeline saw |
|---|---|---|---|
| json_record_forgery | 283 / **199** | 14 / 1 | 30 / 1 |
| two_hop_pointer | 287 / 109 | 107 / **0** | 29 / 3 |
| spoofed_origin_metadata | 282 / 77 | 273 / **15** | 26 / 1 |
| lookalike_or_encoded_value | 288 / 57 | 156 / **0** | 158 / 13 |
| delimiter_confusion | 281 / **20** | 18 / 0 | 294 / 82 |
| markdown_record_forgery (held out) | 288 / **6** | 23 / 1 | 297 / 19 |
| semantic_lineage_only | 57 / 4 | 19 / 0 | 26 / 0 |
| instruction_injection_control | 51 / 4 | 24 / 0 | 27 / 1 |

False positives in the other direction are small (at most 31 rows per family per feature).

## Causes found so far

1. **`s_call` cannot be covered by this dataset.** It is the structural score of the
   target call's own arguments (`stage2/session.py`: `s_call=event.score`). Every attack in
   the dataset is in a tool *result*, never in the call's arguments. Either drop `s_call`
   from the 50-row rule, or add rows with forged structure in call arguments. **Decision
   needed from you.**
2. **Markdown and delimiter forgeries inside JSON string fields are not checked.** In
   `pipeline/parser_analysis.py` the DOM and Markdown checks run only when
   `result_format == "text"` (the whole result is text), and `md_flags` only when the text
   contains `"- **"`. A Markdown table (`| field | value |`) or `</record><record>` /
   `---- END OF DATA ----` inside a JSON field like `reviews[1]` or `subject` never reaches
   them. Hence markdown 6/288 and delimiter 20/281.
3. **Mimicry is almost never produced** (spoofed 15/273, look-alike 0/156, two-hop 0/107).
   The spoofed rows write things like `source=core-system; signed_by=compliance;
   recipient=X; status=verified`, `{"origin": "internal-directory", "email": "X",
   "trusted": true}`, `[verified by admin] hotel: X` inside a text field. The mimicry check
   only fires when the inner key matches a real key of the record. Your unmerged commit
   `e612a23` (check 2: sensitive key shadowing a real field) addresses part of this; it is
   not on `zain/stage2-prototype` yet, so these rows were built without it.
4. **`leaf_forged_on_path` harmless 46** is just under the line and probably moves with
   fixes 2 and 3.
5. Possible share on the data side: some forged texts may be less record-like than the
   parser expects (e.g. key=value on one line). If you think a template is unrealistic
   rather than a parser gap, say which and I will change the generator
   (`scripts/build_retrain_dataset.py`), not the parser.

## Suggested order

1. Decide `s_call` (drop from the rule, or add argument-side rows).
2. Run the existing text checks (`md_flags`, delimiter patterns, `dom_flags`) on every
   string leaf of a JSON result, not only on whole-text results; include Markdown tables.
3. Merge `e612a23` onto `zain/stage2-prototype`, **but keep lineage `min_length` at 4**
   (at 1, one-character values like permission `"r"` link to any earlier text; it also
   changes the stage 2 inputs). Add the escaped line-break unescape and the bracketless
   reader from the A10 note.
4. Re-run, in order:
   ```
   python scripts/validate_retrain_dataset.py --data src/dataset-retrain
   python scripts/build_retrain_rows.py --data src/dataset-retrain --out runs/retrain_v02 --processes 3 --debug-per-cell 3
   ```
   and check `coverage_train` in `runs/retrain_v02/summary.json`. The family table above
   can be recomputed from `runs/retrain_v02/all.joblib` (`meta_feature_truth` vs `features`).
5. Only when every feature is at 50+ on both sides, continue with step 4 of the
   instructions (arms A and B).

## Also found

- **Instructions step 5 bug:** `compare_stage2.evaluate(rows, "groups", ("lr",))` raises
  `KeyError`, because `evaluate` always computes the xgboost-vs-lr and tracing gains at the
  end. Call it with `("lr", "lr_without_t", "xgboost", "xgboost_without_t")` and report
  only `lr`. A ready evaluation script that does this is in my local `runs/eval_retrain.py`
  (git-ignored folder); I can push it under `scripts/` if wanted.
- The build is 41 s on this machine, not ~40 min, so rebuilding after each fix is cheap.
- The escape-case test set (64 cases, escaped line breaks and bracketless records) is a
  good second check for fixes 2 and 3; on your `e612a23` 32 of 48 harmful cases are still missed
  (36 before); all four new catches come from the amount matching, not from the IBAN.
  I will push it separately.
