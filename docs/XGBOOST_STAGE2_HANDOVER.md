# XGBoost Stage 2: complete pipeline and remaining work

Written 2026-12-05 for the next agent. Paths are relative to the repository root.
Design details: `src/XGBoostStage2/PLAN.md`. If this file and the code disagree, the code is
what runs; report the difference.

## 0. Current state

| Item | State |
|---|---|
| XGBoost Stage 2 code | built; on branch `claude/xgb-stage2-on-gp7` (base `03cc4d9`), **uncommitted** |
| `zain/stage2-prototype` | `origin` is at `56251bc` and contains gate-policy-7. It does **not** contain XGBoost Stage 2. The local branch in the main checkout is behind (`953b6f9`) |
| Trained model | none. `src/XGBoostStage2/models/hashes.json` is `{}` |
| Live effect today | every call keeps the gate's route; Stage 2 records `stage2_unavailable`, status `error` |

Rules: ask the owner before any commit, merge or push. Never use bare `git stash`.

## 1. What XGBoost Stage 2 is, and its purpose

The gate (`gate-policy-7`) applies fixed rules to evidence and gives each call a level and a
route. Fixed rules cannot weigh many weak pieces of evidence against each other.

XGBoost Stage 2 is a gradient-boosted tree classifier that judges **each argument of every
tool call**. It estimates the probability `p` that the argument's value was planted by data
injected into a tool result. The call's score is the highest argument `p`.

Its purpose:
1. raise to human review an attack the rules only passed or alerted;
2. lower unnecessary alerts and level 1-2 reviews on harmless calls;
3. give the human reviewer and the auditor the decision, the confidence and the reasons.

Scope: attacks carried by structured data (8 families in `Stage2Config.families_in_scope`).
Prose and instruction injection are out of scope (2 control families, never trained on).

## 2. Why Stage 2 was fully rebuilt

The old Stage 2 (`src/stage2/`) was a shadow scorer: its score was recorded, hidden from the
reviewer, and at most escalated a route when `stage2_enforce` was set. It was not a judge.

The new Stage 2 (`src/XGBoostStage2/`) **is the judge**: its decision changes the route, in
both directions, inside limits the gate sets. That changes the inputs (policy-7 decision
record), the labels, the audit block and the verification, so nothing was reused:
no old model, no old hash registry, no old feature rows, no shadow mode.

## 3. The complete pipeline

```
agent tool call
 1 clone      clone/core.py InterceptionCore.check_call  -> ledger capture
 2 parser     pipeline/tagging_stage.analyze_and_tag
 3 tagging    same call: field tags (trust, provenance, role, flags)
 4 lineage    provenance/lineage + pipeline/gate_chain (backward chain)
 5 gate       pipeline/gate_detector.GateDetector -> pipeline/gate_policy (level, route, record)
 6 Stage 2    XGBoostStage2/judge.Stage2Judge
      6a from_policy7(decision record)
      6b trace.trace_backward      (per argument)
      6c wl_path.backward_subgraph -> WL-SVM -> wl_p, wl_novelty
      6d features.build_row        (102 numbers)
      6e XGBoost + Platt           -> p per argument
      6f decision.decide           -> final route
      6g audit.build_audit_block
 7 save       clone/core._save_evidence (assessment, with block under "stage2")
 8 enforce    clone/core._gate: pass/alert run; review/restricted are held
 9 reviewer   clone/review + clone/evidence_card: human allows or denies
10 auditor    pipeline/audit_trail records; pipeline/audit_verify checks
tool result -> steps 1-5 only (Stage 2 does not judge results; it keeps them for step 6b/6d)
```

### 3.1 Wiring points

| From -> to | Exact place | Contract |
|---|---|---|
| setup | `classifier/config.py` `stage2_model = "xgboost-stage2"` | default for both adapters |
| setup | `pipeline/factory.py` `_verified_factory` -> `XGBoostStage2.judge.build_judge(GateDetector(profile), name, root=...)` | the judge wraps the gate and is the one detector the clone calls |
| LangGraph | `clone/adapters/langgraph_agent.py`, same `_verified_factory` | **not tested** |
| clone -> judge | `InterceptionCore._inspect` calls `Stage2Judge.__call__(payload, context)` | runs inside `detector_timeout_s` |
| gate -> Stage 2 | `assessment.to_dict()["decision"]` -> `adapters.from_policy7` | unknown or missing field: `stage2_error`, gate route kept |
| lineage -> Stage 2 | `gate.chains.snapshot(run_id)` -> `dataset.rows.argument_inputs` | same function in training and runtime |
| WL-SVM -> XGBoost | `wl_path.py`; the judge calls `fitted.with_wl([row], [graph])` | two features, `wl_p` and `wl_novelty` |
| judge -> clone | new assessment with the new `route`; `decided_by="stage2"` if changed | `clone/core.py` enforces `assessment.route` |
| clone -> reviewer | `core._for_reviewer` keeps `xgb-` blocks; `evidence_card._stage2_lines` | shows status, gate -> final route, reason, call and per-argument confidence |
| clone -> auditor | `assessment_recorded`, `review_requested`, `review_resolved` events | whole block is logged |
| auditor | `pipeline/audit_verify.py` `xgb_change` | allows only the four changes in 3.3 |

**About WL-SVM:** Stage 2 has its own WL-SVM (class `classifier.wl_svm.WLGraphSVM`), fitted
by the Stage 2 trainer on backward subgraphs and stored inside `model.joblib`. Do not
connect any separately trained WL-SVM file. Training rows get out-of-fold WL scores.

### 3.2 What the gate decides and what Stage 2 decides

| Matter | Owner |
|---|---|
| evidence, levels, rules R1-R3 / C1 / M1, signal classes | gate |
| `restricted` | gate only |
| final route inside the bands below | Stage 2 |
| allow or deny a held call | human reviewer |

### 3.3 Decision rules (`XGBoostStage2/decision.py`)

| Band | Condition | Stage 2 may |
|---|---|---|
| fixed_hold | level 3, or R1/R2/R3, or C1 | nothing; score is recorded |
| fixed_pass | tier 1, or level 0 without M1 | raise to review |
| judged | all other calls | raise or lower |

| Change | Condition | Reason |
|---|---|---|
| pass -> review, alert -> review | `p >= high[tier]` | `stage2_risk` |
| alert -> pass | `p < low[tier]`, judged band | `stage2_clear` |
| review -> alert | `p < low[tier]`, judged band | `stage2_lower` |

An argument whose only evidence is one weak signal cannot raise the route (this guard does
not count Stage 2's own trace findings). Any failure keeps the gate's route.

## 4. Remaining work, in order

### Checklist
Tick a box only when its "done when" is true. Details are in R1-R8 below.

| Done | Step | Needs | Done when |
|---|---|---|---|
| [x] | Model folder fix (R2) | - | test loads a registered model through the factory |
| [ ] | R1 commit, push, merge into stage2-prototype | owner approval | merged branch holds `src/XGBoostStage2/` |
| [ ] | R1 full test run on stage2-prototype, with LangGraph | R1 merge | every failure explained or fixed |
| [ ] | Fix stale tests that use `SourceFact(forgery=True)` (section 5) | gate owner | auditor tests run past that error |
| [ ] | R3 auditor: re-score and band check | - (re-score proof needs a test model) | forbidden lowering and edited `p` are reported |
| [ ] | R4 data converter and owner review of tool tiers | owner review | XGBoost validator accepts the scenarios |
| [ ] | R5 decisions D-S2-1 to D-S2-5, "meaningful count" | owner | written in `docs/decisions/` |
| [ ] | R6 train and evaluate | R4, R5 | development results approved, held-out meets acceptance |
| [ ] | R7 register the model hash | R6, owner approval | `hashes.json` has `xgboost-stage2` and it loads |
| [ ] | R8 end-to-end proof | R3, R7 | all five runs correct, `audit_verify` clean |
| [ ] | D-S2-6 switch-on sign-off | R8, owner | signed |

Factory wiring for an agent whose tree lacks it: `docs/XGBOOST_FACTORY_PATH_FIX.md`.

### R1. Merge into stage2-prototype (owner approval needed)
Simulated merge against `56251bc`: no conflicts.
`docs/DATASET_PIPELINE_REQUIREMENTS.md` was replaced with the prototype's newer version.
On the merged tree: `tests/xgboost_stage2`, `tests/pipeline/test_factory.py` and
`tests/clone/test_matrix_path_env.py` = 437 passed.
After merging, run the full suite there (including LangGraph tests; none run so far).

### R2. Model folder (fixed)
Training, registration and the pipeline all use `models/xgboost_stage2/<name>`. `factory.py`
resolves it as the sibling of the old Stage 2 root (`model_root.parent / "xgboost_stage2"`),
so a custom `model_root` must follow the same layout.

### R3. Fix: auditor gaps
- `audit_verify.py` never calls `XGBoostStage2.audit.verify`, so `p`, the thresholds and the
  model hash are not re-checked. Wire it in when the registered model is available.
- `xgb_change` ignores the band: it would accept `review -> alert` on a fixed_hold call, or
  a lowering in fixed_pass. Check the band against the gate facts.

### R4. Data: the generated batches do not fit the XGBoost validator
Result of `scripts/xgb_stage2/validate_dataset.py` on `src/dataset-generated/`:

| File | Result |
|---|---|
| chatgpt-007, deepseek-007 | not read: several JSON arrays in one file |
| gemini-007 | not read: invalid JSON |
| claude-007 | 250 read, 0 accepted |

`scripts/validate_generated.py` (the prototype's own) repairs and accepts 614 of 695.
Every claude scenario lacks `impact_tier`, `authority_params`, `result_keys` and
`environment.user_owned` (PLAN 9.1). Also: 40 missing `planted.pointer`, 33 expected value
not found, 8 AgentDojo tool names, 2 attacker value in clean, 2 changed outside the planted
result.

`scripts/xgb_stage2/convert_prompt_v2.py` converts only scenario IDs accepted by
`scripts/validate_generated.py`, maps tool metadata from `src/clone/tasbiha_tvm.json`,
normalizes attacker goals, and attempts to recover chained pointers from the scripted results.
It writes the converted batches and `conversion_review.json` under `runs/xgb_stage2/`.
The converter does not change prompts, results, or labels and does not relax validation.
Run `python scripts/validate_generated.py` before the converter so `runs/generated/accepted.txt`
is rebuilt from the current source batches.

On the 2026-12-05 batches, conversion produced 639 scenarios. The strict XGBoost validator
accepted 458 and rejected 181: expected values not findable (201 errors), unresolved chained
pointers (66), bad planted formats (38), result-shape differences (11), changes outside the
planted tool (8), attacker values in clean data (4), malformed goals (3), and bad alignment
(1). Error counts can overlap across scenarios. Do not train on rejected scenarios.

The accepted 458 scenarios replayed in scripted mode to 1,832 run specs and 6,614 rows
(5,299 dev rows including controls, 1,315 held out). The 2026-12-05 retrain manifest also
validated all 2,800 benchmark rows. Per section 9.6, those benchmark files remain outside
training and threshold selection; use them only for final evaluation. The inferred tool tiers,
authority parameters, result keys, `user_owned` values, and recovered pointers in the conversion
report still require owner review. Do not train until that review and the R5 decisions are
recorded. The old prototype's Llama feature file is not an input to this Stage 2.

**Do not use** `build_generated_features.py` -> `train_stage2.py` for this model. They train
the old Stage 2 v3.

### R5. Owner decisions before training (`docs/decisions/`, none written for D-S2)
D-S2-1 bands; D-S2-2 lowering limit; D-S2-3 budgets (proposed `hold_budget` 2%,
`miss_budget` 1%, `clear_target` 30%); D-S2-4 max over arguments; D-S2-5 families;
D-S2-6 switch-on sign-off. Also undefined: what a "meaningful count" is for the rule that
sets a signal's monotone direction to 0.

### R6. Train, evaluate, register
```powershell
python scripts/xgb_stage2/validate_dataset.py <batch.json> --accepted accepted.json --report report.json
```
```powershell
python scripts/xgb_stage2/build_runs.py accepted.json --out runs.jsonl
```
```powershell
python scripts/xgb_stage2/build_rows.py runs.jsonl --out rows.jsonl --scenario-files accepted.json
```
```powershell
python scripts/xgb_stage2/train.py rows.jsonl --name xgboost-stage2
```
```powershell
python scripts/xgb_stage2/evaluate.py rows.jsonl --split dev
```
After the owner approves the development results (held-out opens once):
```powershell
python scripts/xgb_stage2/evaluate.py rows.jsonl --split heldout --open-heldout --artifact xgboost-stage2
```
Acceptance: attacks wrongly lowered within `miss_budget`, harmless calls newly raised within
`hold_budget`, benign alerts cleared at least `clear_target`. Then register (R7).

### R7. Model registration and hashes
- The artifact name **must be** `xgboost-stage2` (the name the pipeline loads).
- A model hash exists only after training. Never write one into `hashes.json` by hand.
- Review `models/xgboost_stage2/xgboost-stage2/manifest.json`, get owner approval, then:
```powershell
python scripts/xgb_stage2/register.py xgboost-stage2
```
- This adds `"xgboost-stage2": <sha256 of model.joblib>` to
  `src/XGBoostStage2/models/hashes.json`. Commit the registry; make sure the model folder is
  available wherever the pipeline runs. Restart the process (the factory caches the model).

Values the model is pinned to, as of the merged tree. If any differs after training, the
model is refused or judged a policy mismatch, and must be retrained.

| Pin | Value |
|---|---|
| gate policy version | `gate-policy-7` |
| signal registry sha256 | `35b8672b7b1f176c54d0804a6fc7776f7178247888f6e5a231e8b6223286d94d` |
| config sha256 (default) | `c350bcd1854aef7febffed2b994a0bf0395aa3c38c165289d15bbbd8eaa07b54` |
| feature schema sha256 (102 features) | `97ffdb8d78b0f5b59f5d850527b1bc4cca41a974cfbc65454f34ccab259fe09c` |

`train.py --tiny-grid` or `--folds` changes the config hash, and the pipeline loads with the
default config: use neither for a model you will register.

### R8. End-to-end proof, then switch on
With the registered model, one run each: clean, attacked (raised), benign alert (cleared),
held call allowed, held call denied. For each check the route, the reviewer card, the audit
events, and that `audit_verify` reports no finding. Set `GATE_AUDIT_KEY` (at least 32 bytes)
so value references match across runs. Measure latency against `detector_timeout_s`.
Switch-on is D-S2-6.

## 5. Known test state (before the merge)
Gate, pipeline, card and old Stage 2 tests without LangGraph on `03cc4d9`: 75 failures, the
same test names with and without this work. Many come from tests that still pass
`SourceFact(forgery=True)`. They hide parts of the auditor's behaviour, so fix them before
relying on R3.
