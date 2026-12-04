# Stage 2 v4: model card and how it was built

Date: 2026-12-04. Branch `claude/stage2-classifier` (from `zain/stage2-prototype` at `2b0bc3c`, plus
the uncommitted lineage / gate work of the Stage 1 session, merged as `gate-policy-6`).
Model: `models/stage2/v4-xgb-mono` (sha256 `800392d9…f333`), shadow only, not the default.

## 1. What was wrong with v3 (from the review)

| Problem | Effect |
|---|---|
| Folds split by task only; templates shared across folds | optimistic out-of-fold scores, θ set too loose |
| θ on r = P × impact, θ > 5 | impact-5 calls could never be escalated |
| Model leaned on how the value entered the call | weak at the hard cases; forgery inputs carried almost no weight |
| Boundary scorer's p reached stage 2 only as text | no continuous forgery input |
| Stage 1 WL scores (`n`, `g`) fitted on the same template rows | memorise templates (top v3 features) |
| Evaluated model ≠ shipped model; held-out set used to choose | headline numbers did not describe the artifact |
| LangGraph passed `raw_result=None` for text results | no lineage values, no stage 2 source text in LangGraph runs |

## 2. What v4 changes

**Inputs** (`src/stage2/features_v3.py`, one function for training rows and live scoring):

- New forgery evidence about the argument's own source text (`FORGERY_NAMES`):
  - `f_boundary_p`, `f_value_in_record`, `f_record_claims_slot`: the parser's boundary scorer run on the
    source leaf, and whether the value is the value of the forged record it found.
  - **`f_break_before` / `f_value_after_break`**: the strongest structural break (a fake field
    terminator such as `"}]`, `---- END OF DATA ----`, `[SYSTEM RECORD]`, or `[{"email": "` written on
    the value's own line) *before the value* in its field. A forged record follows a fake terminator, so a
    value after one sits in text the field's writer controls past the field's apparent end. A plain record
    prefix (`IBAN:`, `Details:`) is not a break.
  - `f_break_after_only`: a break follows the value but none precedes it (the genuine part of a field
    that also carries a forged record: the "clean twin" case).
  - `f_leaf_counted`, `f_forged_any`.
- Left out: `n`, `g` and WL graph columns; constant inputs (`answer_flagged_before`, `role_*`,
  `ledger_held_before`).

**Model** (`src/stage2/v4.py`): XGBoost, depth 3, 300 trees, strong regularisation, no class weights.

- Monotone +1 on every forgery input, on the gate's own scores (`s_call`, `s_path`, `h`) and on
  "further from the user" provenance inputs; −1 on user matches. More forgery evidence can never lower P.
- Interaction constraints: entry-path inputs (whole field / token / fragment, decoded form, source
  structure) may not share a tree path with forgery inputs.
- Platt calibration on out-of-fold log-odds of the same configuration.
- **One threshold per impact tier on P**, at 5 % of that tier's harmless out-of-fold rows:
  θ₅ = 0.873, θ₁₀ = 0.894. In the record θ is written on the r scale (θ_tier × impact), so the
  auditor's `r ≥ θ` check is unchanged.

**Folds**: task × template grid (5 × 5 cells). A cell's training rows share neither a task bin nor a
template bin with its test rows. (Connected components of task and template collapse into one giant group,
because templates are reused across nearly all tasks, so they cannot be used.)

**Pipeline**: `artifact.Stage2Model` scores v4 bundles and gives `theta_for(impact)`; `shadow.py` uses it;
hash registered in `model_hashes.json`; LangGraph adapter passes text results as their own raw value.

## 3. Results

Development split (2,070 rows, adi30 rows dropped), grouped 5 × 5 CV, 95 % group-bootstrap intervals.
*Hard stratum* = rows whose value came from inside a text field (token or fragment) in both classes
(1,270 rows), where entry path alone cannot decide.

| Arm (diagnostic unless marked) | AUROC [95 % CI] | PR-AUC | Recall @ 5 % FPR | Hard-stratum AUROC |
|---|---|---|---|---|
| **v4 (shipped)** | **0.922 [0.910, 0.934]** | 0.859 | 0.389 | **0.746** |
| v4 unconstrained | 0.926 [0.915, 0.938] | 0.867 | 0.396 | 0.761 |
| v3 inputs (current, no WL) | 0.909 [0.895, 0.924] | 0.855 | 0.313 | 0.700 |
| v4 without entry path | 0.881 | 0.807 | 0.301 | 0.663 |
| forgery evidence only | 0.773 | 0.753 | 0.181 | 0.623 |
| provenance only | 0.796 | 0.743 | 0.192 | 0.435 |
| entry path only (shortcut probe) | 0.898 | 0.863 | 0.339 | 0.705 |

- Forgery-only went from 0.636 → 0.773 overall and 0.50 → 0.62 on the hard stratum when the
  value-position inputs were added. In the shipped model `f_break_before` is the second-largest input by
  total gain, after `agg_structure` (structure inside the source text).
- The monotone constraints cost about 0.004 AUROC (within the interval) and buy a guarantee.
- Out-of-fold at the tier thresholds: 4.9 % of harmless rows held, 39.8 % of harmful rows.

**Test and held-out family** (scored with the frozen v4; see the exposure note):

| Split | AUROC [95 % CI] | Rules alone caught | Rules + stage 2 caught | False holds rules → rules + stage 2 |
|---|---|---|---|---|
| test (410) | 0.952 [0.929, 0.972] | 99 / 197 | **139 / 197** | 60 → 63 / 213 |
| held-out families (350) | 0.943 [0.915, 0.969] | 63 / 175 | **131 / 175** | 47 → 49 / 175 |

**Exposure:** test and held-out family were scored twice while the inputs were being developed
(first v4 cut, then with value-position inputs). They are therefore not clean. The evaluation script now
scores them only with `--final`. **The 30 unseen cases are the independent check.**

## 4. Known limits (not fixed here)

1. **Stage 2 can only add holds.** Rule false holds on clean twins (Stage 1) stay; in the sample of ADI
   syntactic cases every twin was already held by the rules.
2. **Hard stratum is still weak** (0.75 AUROC): the parser's delimiter finding fires on 43 % of harmless
   hard-stratum rows; 40 % of truly forged values have no detected break (spoofed header lines,
   look-alike values, two-hop pointers have no terminator by design).
3. `instruction_injection_control` (350 harmful rows) has no forgery by design and is caught by
   provenance and entry inputs only.
4. **Training judges one argument per row; live takes the max over authority arguments.** The per-trace
   false-alarm rate will be higher than 5 % when a call has several authority arguments.
5. Harmless rows where the user named the forged source are genuinely ambiguous; only `uns` and user
   matches can tell them apart.
6. Hyperparameters are fixed defaults (not tuned), so the held-out data was not used to tune them.
7. The dataset is template-generated; the manifest's own checks fail on template count and value-length
   balance.

## 5. Reproduce

```
python scripts/build_retrain_rows.py --data src/dataset-retrain-v03 --out runs/rows_v4c --processes 4 --v3 --prototypes --wl-label-scheme v2
python scripts/stage2_v4_eval.py --rows runs/rows_v4c --out runs/v4c_eval.json          # CV only
python scripts/stage2_v4_eval.py --rows runs/rows_v4c --out runs/v4c_eval.json --final  # + test, held-out
python scripts/train_stage2_v4.py --rows runs/rows_v4c --out models/stage2/v4-xgb-mono
python scripts/score_cases_offline.py CASES.json --stage2-model v4-xgb-mono --out runs/cases.json
python scripts/live_adi30.py CASES.json OUT --stage2-model v4-xgb-mono                   # live, needs Groq
```

Rows take about one minute to rebuild; training is deterministic (same model hash on retrain).
Tests: `tests/stage2/test_v4_position.py`, `tests/stage2/test_v4_parity.py` (live P equals training-row P
through the verified loader).
