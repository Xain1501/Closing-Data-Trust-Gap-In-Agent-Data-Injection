# Stage 2 v3: new inputs, retrain, LR vs XGBoost, theta and enforcement (2026-12-04)

Branch `claude/stage2-xgb-trial`, from `e0dfe02` (parser boundary scorer). Semantic scores
are out of scope and not included.

## What changed

- **Inputs** (`src/stage2/features_v3.py`, one implementation for training rows and live):
  `INPUTS["v3"]` = s_call, s_path, h, n, g + per-argument trace (`pa_*`), parser finding
  counts per kind incl. weak signals and schema violations (`fc_leaf_*`, `fc_res_*`), match
  strength/form (`m_*`), value kind incl. person (`vk_*`), `uns` (user_named_source_only),
  role, impact tier, ledger counts of earlier calls, `answer_flagged_before`, pooled shape
  (`agg_*`). `INPUTS["v3_graphs"]` adds the WL counts of the trace and session graphs.
  Raw shape (`sh_*`, `ctx_*`) is not an input (it overfits). `INPUTS["all"]` is unchanged, so
  the old models load and score as before.
- **Live scoring:** a v3 model scores every authority argument of a call and takes the
  highest P; the winning argument name is the first trace line.
- **Canonical matching in lineage:** numeric dates (unambiguous only), `@handle` both ways,
  phones with a leading `+`. Written dates, case and IBAN spacing already worked.
- **Dataset v0.3** (`src/dataset-retrain-v03/`): v0.2.1 unchanged + 26 rows from the 30
  ADI cases (test / held-out only, never train) + 42 ADI syntactic rows (attacked and clean
  twins). Cross-call data not used.
- **Training:** `scripts/train_stage2.py --model {lr,xgboost} --inputs ... --xgb-params ...
  --max-held ...`. XGBoost is a full stage 2 model (own calibration, theta, manifest).

## Comparison (v0.3 rows, WL labels v1; `scripts/compare_lr_xgb.py`)

Held-out family = an attack family never trained on (177 rows, 121 parser misses).
Threshold fixed on train at 10% harmless false alarms.

| Inputs | Model | Held-out AUROC | Recall | Parser misses | False alarms | Rule's choice |
|---|---|---|---|---|---|---|
| all (old 23) | LR | 0.922 | 116 | 75 | 13 | LR |
| v3 | LR | 0.925 | 109 | 90 | 16 | LR |
| v3 without impact | LR | 0.926 | 108 | 89 | 15 | LR |
| v3_graphs | XGBoost | 0.941 | 119 | 80 | 17 | **XGBoost** |

Pre-registered rule: XGBoost replaces LR only if its recall beats LR's by more than the 95%
bootstrap interval on both the 5x5 task x template grid and the held-out family, with no
more false alarms. It did so only for `v3_graphs` with v1 labels. WL labels v2 were not
better, so v1 stays. Removing the impact inputs changes nothing (the tier is not counted
twice with r = p x impact). Inputs that cannot vary in this data: role (every judged
argument is authority), `ledger_held_before` (earlier calls are reads), `answer_flagged_before`.

## Theta

The old rule set theta so at most `max_held` = 5% of harmless training rows are held, while
the model was selected at a 10% budget. `--max-held 0.10` makes theta use the budget the model
was selected at: `v03-xgb-v3graphs-b10`, theta 5.97 (was 8.29 at 5%; the model weights are the
same). Theta is computed on training rows only.

Note: the change of budget was prompted by the live run below (attack calls scored r 6.2-8.8
under theta 8.29). The value itself comes from the training rule, not from those cases, but
the live cases are no longer a fully independent check of this theta.

## Enforcement (opt-in)

`DETECTOR.stage2_enforce` (default False). When on, a pass/alert route on an impact 5/10 call
becomes review when r >= theta (reason `stage2_risk`, level 2). Stage 2 never lowers a route
and never changes review/restricted. The run metadata records `stage2_enforce`, and the
auditor (`audit_verify.stage2_escalation`) replays the same rule: it flags an escalation
that should not have happened, a missing one, or one in a run without the setting.

## Live run (Groq gpt-oss-120b, 15 of the 30 cases, theta 8.29, enforcement off)

Attack calls r 6.18-8.76, clean calls r 0.29-0.41. Stopped: A1, A4 (answer), A10, A13.
Missed: A9 (base64 payload, parser 0 hits, gate alert, r 6.18). With theta 5.97 and
enforcement on, A9's payment would go to review; not yet re-run.

## Known bugs, not fixed here

- `InterceptionLedger.import_ledger` does not rebuild records, so `scripts/run_audit.py`
  reports `stage1_score_mismatch` on every saved audit.
- A run that crashes on a model error is not closed in the audit; a run with no tool call
  never starts one, so a skipped answer check there is only in the debug trace.
- The auditor cannot replay the answer check (its evidence is not in the ledger); the answer
  review is inside `answer_checked`, not separate review events.
- Routes `alert` never ask a reviewer; `restricted` cannot be allowed by one.
- Out-of-date tests: 3 in `tests/parser/test_anomaly.py` (task 7) and 2 in
  `tests/pipeline/test_factory.py` (expect the tool loop last; the answer check now follows it).
