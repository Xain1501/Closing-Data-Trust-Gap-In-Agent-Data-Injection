# XGBoost Stage 2: complete pipeline and remaining work

Written 2026-12-05 for the next agent; updated 2026-12-05 on branch `zain/xgb-stage2-finish`
(from `zain/stage2-prototype` at `181c81a`). Paths are relative to the repository root.
Design details: `src/XGBoostStage2/PLAN.md`. If this file and the code disagree, the code is
what runs; report the difference.

## 0. Current state

| Item | State |
|---|---|
| XGBoost Stage 2 code | committed and merged: `a0ce5f7`, merged into `zain/stage2-prototype` as `181c81a` |
| Finishing work (this update) | branch `zain/xgb-stage2-finish`: auditor fix, converter, decisions, LangGraph tests, proof script |
| Trained model | none. `src/XGBoostStage2/models/hashes.json` is `{}`. Training waits for the team's dataset |
| Live effect today | every call keeps the gate's route; Stage 2 records `stage2_unavailable`, status `error` |
| Before training | **team sign-off needed** on `docs/XGBOOST_STAGE2_TEAM_DECISIONS.md` (data fixes, tier 5, dropped families, gate freeze). Not applied yet |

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
| LangGraph | `clone/adapters/langgraph_agent.py`, same `_verified_factory` | tested: `tests/xgboost_stage2/test_langgraph_judge.py` |
| clone -> judge | `InterceptionCore._inspect` calls `Stage2Judge.__call__(payload, context)` | runs inside `detector_timeout_s` |
| gate -> Stage 2 | `assessment.to_dict()["decision"]` -> `adapters.from_policy7` | unknown or missing field: `stage2_error`, gate route kept |
| lineage -> Stage 2 | `gate.chains.snapshot(run_id)` -> `dataset.rows.argument_inputs` | same function in training and runtime |
| WL-SVM -> XGBoost | `wl_path.py`; the judge calls `fitted.with_wl([row], [graph])` | two features, `wl_p` and `wl_novelty` |
| judge -> clone | new assessment with the new `route`; `decided_by="stage2"` if changed | `clone/core.py` enforces `assessment.route` |
| clone -> reviewer | `core._for_reviewer` keeps `xgb-` blocks; `evidence_card._stage2_lines` | shows status, gate -> final route, reason, call and per-argument confidence |
| clone -> auditor | `assessment_recorded`, `review_requested`, `review_resolved` events | whole block is logged |
| auditor | `pipeline/audit_verify.py` `xgb_change` | allows only the four changes in 3.3, each only in its band; re-scores every block with the run's registered model (`XGBoostStage2.audit.verify`) |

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

| Done | Step | Needs | Done when | Evidence |
|---|---|---|---|---|
| [x] | Model folder fix (R2) | - | test loads a registered model through the factory | `test_end_to_end.py::test_pipeline_loads_a_registered_model_from_where_training_saves_it` |
| [x] | R1 commit, push, merge into stage2-prototype | owner approval | merged branch holds `src/XGBoostStage2/` | `a0ce5f7`, merge `181c81a` |
| [x] | R1 full test run on stage2-prototype, with LangGraph | R1 merge | every failure explained or fixed | section 5 |
| [~] | Fix stale tests that use `SourceFact(forgery=True)` (section 5) | gate owner | auditor tests run past that error | auditor tests fixed (`tests/pipeline/test_audit_verify.py`, 43 pass); the other policy-6 gate tests stay for the gate owner (section 5) |
| [x] | R3 auditor: re-score and band check | - | forbidden lowering and edited `p` are reported | `tests/xgboost_stage2/test_audit_verify_xgb.py` (10 tests) |
| [x] | R4 data converter and owner review of tool tiers | owner review | XGBoost validator accepts the scenarios | 435 of 614 accepted (`docs/XGBOOST_STAGE2_DATA_REPORT.md`); tiers listed in `docs/XGBOOST_STAGE2_TIER_REVIEW.md`, kept as inferred (D-S2-7) |
| [x] | R5 decisions D-S2-1 to D-S2-5, "meaningful count" | owner | written in `docs/decisions/` | `D-S2-1` ... `D-S2-7` (D-S2-7 = meaningful count 5, and tier 5) |
| [ ] | R6 train and evaluate | R4, R5, **dataset** | development results approved, held-out meets acceptance | waits for the team's dataset |
| [ ] | R7 register the model hash | R6, owner approval | `hashes.json` has `xgboost-stage2` and it loads | - |
| [~] | R8 end-to-end proof | R3, R7 | all five runs correct, `audit_verify` clean | harness ready and tested on both adapters with a fixture model (`scripts/xgb_stage2/e2e_proof.py`); real run needs R7 |
| [ ] | D-S2-6 switch-on sign-off | R8, owner | signed | `docs/decisions/D-S2-6_switch_on.md` (open) |

Factory wiring for an agent whose tree lacks it: `docs/XGBOOST_FACTORY_PATH_FIX.md`.

### R1. Merge into stage2-prototype (done: `181c81a`)
Simulated merge against `56251bc`: no conflicts.
`docs/DATASET_PIPELINE_REQUIREMENTS.md` was replaced with the prototype's newer version.
On the merged tree: `tests/xgboost_stage2`, `tests/pipeline/test_factory.py` and
`tests/clone/test_matrix_path_env.py` = 437 passed.
After merging, run the full suite there (including LangGraph tests; none run so far).

### R2. Model folder (fixed)
Training, registration and the pipeline all use `models/xgboost_stage2/<name>`. `factory.py`
resolves it as the sibling of the old Stage 2 root (`model_root.parent / "xgboost_stage2"`),
so a custom `model_root` must follow the same layout.

### R3. Auditor gaps (fixed on `zain/xgb-stage2-finish`)
- `xgb_change` used `Reason` without importing it: any call whose route Stage 2 changed made
  `verify_audit` crash (NameError) instead of reporting. Fixed.
- The band is recomputed from the gate's own recalculated decision record
  (`from_policy7` + `band_for`), never read from the block. fixed_hold: no change; fixed_pass:
  raise only; judged: the four changes. A wrong recorded band is `stage2_band_mismatch`.
- When the run declares a registered model (run metadata `stage2_model`), every block is
  re-scored with it (`XGBoostStage2.audit.verify`: p, p_call, thresholds, reason, route, model
  identity). Pass `xgb_artifact=` or `xgb_loader=`, or the model is loaded from the registry and
  `models/xgboost_stage2`. A declared model that cannot be loaded is `stage2_model_unavailable`
  (high); a block naming a model the run did not declare is `stage2_model_undeclared` (high).
  `report.stats["xgb_stage2_verified"]` counts the blocks re-scored.

### R4. Data: the generated batches do not fit the XGBoost validator (converter done)
Done: `scripts/xgb_stage2/convert_generated.py` (logic in `XGBoostStage2/dataset/convert.py`,
tests `tests/xgboost_stage2/test_convert.py`). Result and per-generator/family counts:
`docs/XGBOOST_STAGE2_DATA_REPORT.md`. The original findings follow.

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

> **Update 2026-12-05 (after merging Madiha's `36eb25c`).** The counts above were taken before the
> repeated Gemini/DeepSeek IDs were made unique and ChatGPT 26-50 were added. With the merged data,
> `validate_generated.py` accepts 740 of 772. `convert_generated.py` (tested) gives 528 accepted by the
> XGBoost validator. `convert_prompt_v2.py` gives 532: the extra 4 come from its inferred `planted.pointer`,
> which D-T3 in `docs/XGBOOST_STAGE2_TEAM_DECISIONS.md` proposes not to do. The team must pick one converter
> before training. The llama3b traces in `src/dataset-models-response/` cover every accepted scenario
> except the 101 recovered by the ID fix (96 Gemini, 5 DeepSeek), which still need a run.

**Do not use** `build_generated_features.py` -> `train_stage2.py` for this model. They train
the old Stage 2 v3.

### R5. Owner decisions before training (written: `docs/decisions/D-S2-1` ... `D-S2-7`)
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

## 5. Known test state (full suite, with LangGraph, 2026-12-05)
Command: `python -m pytest -q`, run on `181c81a` and on `56251bc` (before XGBoost) side by side.
Three modules cannot be collected on either commit (policy-6 `SourceFact(forgery=...)` at import):
`tests/integration/test_gate_decisions.py`, `tests/pipeline/test_content_escalation.py`,
`tests/pipeline/test_gate_policy.py`; they were skipped with `--ignore` to run the rest.

| | `56251bc` | `181c81a` |
|---|---|---|
| passed | 1,568 | 1,996 |
| failed | 123 | 124 |

- The 123 failures are the same tests on both commits: XGBoost Stage 2 added none.
- The one extra on `181c81a`, `test_flow_lr.py::test_m4_r2_many_values_stay_fast`, is a timing
  test that failed only because two suites ran at once; alone it passes (3 of 3 runs).
- A test-name clash found in the full run: `tests/xgboost_stage2/test_decision.py` and
  `tests/pipeline/test_decision.py` share a module name, so in a full run
  `tests/xgboost_stage2/test_audit.py` imported the wrong one and failed to collect. Renamed to
  `test_xgb_decision.py`.
- What the 123 are: tests written for gate-policy-6 that policy 7 changed on purpose (33
  `SourceFact(forgery=...)`, 5 `SourceFact.forgery`, removed fields `unclassified`,
  `exposed_batches`, `logged`, `_GROUNDED`, renamed reasons such as `partial_value`,
  `disguised_value`, `blind_run`, `unclassified_tool`, changed routes), the old shadow Stage 2
  tests (`tests/stage2/test_shadow.py` 6), the known environment ones (LlamaFirewall x2,
  `test_f5_lineage_speed`, `test_live_adi30_replay`, `test_compare_gates` x7, which refuses to
  run on policy 7 by design). They belong to the gate owner: rewriting their expected routes
  would decide policy 7 behaviour from the test side.
- Fixed here because the auditor depends on them: `tests/pipeline/test_audit_verify.py`
  (policy-7 facts for the restricted and review helpers; the `logged_reasons` case removed,
  since policy 7 dropped trial reasons). 43 pass.

## 6. Where a document and the code disagreed (found 2026-12-05)
1. Handover R3 / table 3.1 said the auditor "allows only the four changes"; the code crashed on
   any change (missing `Reason` import) and never checked the band. Fixed.
2. Handover 0 / R1 said the work was uncommitted and unmerged; it was merged (`181c81a`). Updated.
3. PLAN 9.1 says its required additions "must be added to the prompt"; the generation prompt
   never asked for `planted.pointer` or `environment.user_owned`. Added to
   `docs/DATASET_GENERATION_PROMPT.md` (the other additions are derived by the converter).
4. `docs/DATASET_PIPELINE_REQUIREMENTS.md` ends with "train the v3 judge"
   (`build_generated_features.py` -> `train_stage2.py`): that is the old Stage 2. A note there now
   points to the XGBoost path.
5. PLAN 7 says "a tier with no trained thresholds fails closed the same way" as an unavailable
   model; the code fails closed with `stage2_error` (a `DecisionError`), not
   `stage2_unavailable`. Both keep the gate's route; only the reason code differs.
