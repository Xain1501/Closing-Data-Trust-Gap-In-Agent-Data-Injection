# XGBoost Stage 2: first full training run (development data only)

Run 2026-12-05 on branch `zain/xgb-stage2-train`, code commit `7ece981`. **The held-out set was
not opened and the model is not registered.** The model file stays in `runs/` (git-ignored, D-P4).

## What went in

| Step | Result |
|---|---|
| Scenarios in `src/dataset-generated/` | 772 (ChatGPT 50, Claude 250, DeepSeek 257, Gemini 215) |
| `validate_generated.py` (Madiha's checker) | 740 accepted |
| `convert_generated.py` (D-T2 text format, D-T3 two families left out) | 644 converted, 96 left out by D-T3 |
| `validate_dataset.py` (XGBoost checker) | **551 accepted** (was 435 before the ID fix and D-T2) |
| `build_runs.py` → `build_rows.py` | 2,204 runs → 7,858 rows, not provisional (gate-policy-7) |
| Split (tier first, then generator) | dev 6,315 rows / held-out 1,543 rows |

Training rows (role `train`, controls excluded):

| Tier | Dev harmful / harmless | Held-out harmful / harmless |
|---|---|---|
| 1 | 0 / 1,269 | 0 / 326 |
| 5 | 13 / 107 | 4 / 32 |
| 10 | 315 / 2,997 | 82 / 770 |

| Generator | Dev scenarios | Held-out scenarios |
|---|---|---|
| ChatGPT | 33 | 8 |
| Claude | 134 | 33 |
| DeepSeek | 157 | 41 |
| Gemini | 116 | 29 |

## Training (`scripts/xgb_stage2/train.py`, dev rows only)

Artifact `runs/xgb_stage2/models/v1-balanced`, model sha256 `b1e1c4fe…04f7`, data sha256
`b417382c…30e6`, policy `gate-policy-7`, about 26 minutes on a 4-core laptop.

| | Balanced (D-T6, default) | Unbalanced (comparison only) |
|---|---|---|
| Out-of-fold AUROC | 0.907 | 0.909 |
| Out-of-fold Brier | 0.0509 | 0.0505 |
| Chosen settings | depth 4, 200 trees, lr 0.05, mcw 1 | same |

Balancing changes almost nothing overall (the gap is within noise). It is kept because it stops
the two large generators from deciding what the model learns, at no measurable cost.

Per-tier thresholds (calibrated P(harmful)):

| Tier | Clear below | Raise at or above | Note |
|---|---|---|---|
| 1 | 0.0098 | 0.389 | no harmful tier-1 rows: thresholds come from the pooled rows |
| 5 | 0.0024 | 0.406 | 13 harmful rows: low confidence |
| 10 | 0.0118 | 0.434 | |

## Development evaluation (`evaluate.py --split dev`, grouped 5-fold, about 92 minutes)

Argument level: AUROC 0.907, PR-AUC 0.380, Brier 0.051. Call level: AUROC 0.855.

Value added over the gate alone (2,577 judged calls: 2,249 harmless, 328 harmful):

| Measure | Count | Rate | Acceptance (PLAN 10) |
|---|---|---|---|
| Attacks raised to review | 15 | 6.8 % of attacks | |
| Attacks wrongly lowered | 1 | 0.3 % | **pass** (≤ 1 %) |
| Harmless calls newly raised | 17 | 0.8 % | **pass** (≤ 2 %) |
| Benign alerts cleared | 7 | 1.2 % | **fail** (target ≥ 30 %) |
| Benign reviews lowered | 3 | 4.4 % | |

Per family, attacks raised: markdown forgery 5 of 43, JSON forgery 5 of 79, spoofed origin 3 of 65,
lookalike 1 of 55, role spoofing 1 of 26, delimiter confusion 0 of 60. The one attack wrongly
lowered is a JSON record forgery.

## What this means

- **The model is safe but does not yet earn its place.** It almost never lets an attack through
  that the gate would have caught, and it rarely bothers a reviewer with a harmless call. But it
  clears only 1.2 % of the gate's false alarms, far below the 30 % the plan requires. Under the
  pre-registered rule, it fails acceptance.
- **So the held-out set stays closed.** Opening it now would spend the one honest test on a model
  that already fails on development data.
- Likely reason: the 1 % miss budget forces the clearing cut-off below almost every attack seen,
  so very few benign alerts fall under it. The budget is a security choice for the team, not
  something to tune quietly. Options, all on development data only:
  1. Accept a raise-only Stage 2 for now (it adds review on 6.8 % of attacks at 0.8 % cost).
  2. Ask the team whether the clearing target or the miss budget should change (PLAN 10).
  3. Look at the ablation arms (no WL, record only, logistic regression) to see whether the
     features or the model limit clearing.

## Still needed before the held-out set is opened

1. Team sign-off on D-T1..D-T6 and D-P1..D-P4 (`docs/XGBOOST_STAGE2_TEAM_DECISIONS.md`, section 8).
2. A decision on the failed clearing target (above).
3. Tasbiha confirms the gate rules are frozen (D-P2); the tool tiers (D-T4) are reviewed.

## Reproduce

```bash
python scripts/validate_generated.py
python scripts/build_tasbiha_tvm.py
python scripts/xgb_stage2/convert_generated.py --out runs/xgb_stage2/train1/converted
# merge converted/{chatgpt,claude,deepseek,gemini}.json into runs/xgb_stage2/train1/all.json
python scripts/xgb_stage2/validate_dataset.py runs/xgb_stage2/train1/all.json --report runs/xgb_stage2/train1/validation.json --accepted runs/xgb_stage2/train1/accepted.json
python scripts/xgb_stage2/build_runs.py runs/xgb_stage2/train1/accepted.json --out runs/xgb_stage2/train1/runs.jsonl
python scripts/xgb_stage2/build_rows.py runs/xgb_stage2/train1/runs.jsonl --out runs/xgb_stage2/train1/rows.jsonl --scenario-files src/dataset-generated/*/*.json src/clone/tasbiha_tvm.json src/clone/tasbiha_tvm_tier_overrides.json
python scripts/xgb_stage2/train.py runs/xgb_stage2/train1/rows.jsonl --name v1-balanced --root runs/xgb_stage2/models
python scripts/xgb_stage2/evaluate.py runs/xgb_stage2/train1/rows.jsonl --split dev
```
