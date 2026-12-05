# XGBoostStage2 v0: build plan

Status: v0 built and merged into `zain/stage2-prototype` (`181c81a`); auditor fix, data
converter (`dataset/convert.py`) and decisions D-S2-1..7 on `zain/xgb-stage2-finish`; no trained
model yet (waits for the dataset), 2026-12-05. Originally built on `claude/xgb-stage2-on-gp7` (from
`zain/gate-policy-7` at `03cc4d9`). Owner: Tasbiha. Nothing here reuses `src/stage2/`
(old models, shadow mode, old audit fields, old hash registry). The pipeline now builds
XGBoostStage2 by default (section 7); `src/stage2/` stays until the team retires it.

Source of truth for the gate: `docs/GATE_POLICY_7_SPEC.md` (policy 7, built by another
agent). Where this plan names a gate field, it uses that spec's name.

---

## 0. What Stage 2 is (scope, fixed)

- **Role:** the judge. The gate (policy 7) computes typed evidence and a level. Stage 2
  traces each argument backward through the run, combines its own trace findings with
  the gate's evidence and the WL-SVM path score, and decides the route **inside limits
  the gate sets** (section 6).
- **In scope:** attacks that travel through **structured data**: forged records, delimiter
  confusion, spoofed origin metadata, lookalike or encoded values, two-hop pointers,
  laundering through the agent's own calls, role spoofing in structured fields.
- **Out of scope:** prose and semantic attacks (`semantic_lineage_only`,
  `instruction_injection_control`). Stage 2 reads no free-text meaning. These families are
  kept in the data only as reported controls (section 9.4), never as training targets.
- **No shadow mode.** Stage 2 decides from v0. It is switched on only after the offline
  evaluation in section 10 passes and the owner signs the decision record D-S2-6.
- **Fresh start:** version `v0`, empty model registry, no inherited dataset.

---

## 1. Package layout

```
src/XGBoostStage2/
  PLAN.md            this document
  __init__.py        version string, public names
  config.py          every constant and threshold in one frozen dataclass (section 11)
  contract.py        the input contract: CallView / ArgumentView read from the gate (section 2)
  adapters.py        policy-7 decision record -> views
  signals.py         the signal registry mirror (codes, classes, modules) (section 3.1)
  trace.py           backward tracer and its findings (section 4)
  wl_path.py         backward subgraph -> WL-SVM score, fitted inside folds (section 5)
  features.py        ordered feature schema + row builder (section 3)
  decision.py        limits + thresholds -> route; pure function (section 6)
  model.py           constrained XGBoost, calibration, thresholds, folds (section 8)
  artifact.py        save / load / verify, sha256 manifest, registry (section 12)
  audit.py           Stage 2 audit block + verifier (section 13)
  judge.py           runtime: the detector wrapper that applies the decision (section 7)
  dataset/
    schema.py        validator for the generated scenario format (section 9.1)
    replay.py        scenario -> recorded run through the real pipeline (section 9.2)
    labels.py        per-argument outcome labels (section 9.3)
    rows.py          runs -> feature rows, with group keys (section 9.5)
  models/hashes.json registry, starts empty: {}
scripts/xgb_stage2/
  validate_dataset.py, build_runs.py, build_rows.py, train.py, evaluate.py, register.py
tests/xgboost_stage2/
  one test module per source module, plus test_end_to_end.py
```

Every module starts with a docstring saying what it does, what it reads and what it must
never do. Comments explain *why*, not *what*.

---

## 2. Input contract (what Stage 2 receives)

Stage 2 reads **only** the gate's decision record plus the run's event store. It never
reads raw tool text for meaning.

### 2.1 Per call (`CallView`)
| Field | Type | From |
|---|---|---|
| `tool` | str | record `call.tool` (kept for the audit; **never a feature**) |
| `tier` | 1 / 5 / 10 | record `call.tier` |
| `tier_source` | matrix / superset / unclassified | record |
| `keys_match` | bool | record |
| `profile` | balanced / strict | record |
| `level` | 0-3 | record `call.level` |
| `route` | pass / alert / review / restricted | record `call.route` |
| `call_rules_fired` | set of C1, C2, M1 | record |
| `schema_ok`, `parse_health`, `blind`, `tool_error` | | record (C1 inputs) |
| `lineage_summary`, `content_lineage_summary`, `mixed_grounding` | | record `summary` |
| `arguments` | tuple of `ArgumentView` | record |

### 2.2 Per argument (`ArgumentView`)
| Field | Values | From |
|---|---|---|
| `path` | str (audit only, never a feature) | record |
| `authority` | bool | record |
| `role_source` | matrix / inferred / default | record |
| `value_kind` | identifier / date / number / bool / text | record |
| `value_ref` | redacted ref (audit only) | record (spec section 7) |
| `lineage_status` | USER_MATCH, SYSTEM_LINK, RUN_LINK, EXTERNAL_LINK, UNLINKED, NOT_APPLICABLE | record |
| `match_strength` | whole_field / token / fragment | record |
| `match_form` | exact, canonical, date, stripped, decoded, near, joined, in_address | record |
| `source_kind` | structured_field / in_text / prompt / none | record |
| `chain_ends` | user / system / no_input / open (+ incomplete) | record |
| `detected` | list of (code, class, module, source ref) | record |
| `chain` | list of hops: (hop, tool, flags, complete) | record |
| `rules_fired` | set of R0-R12 | record |
| `level` | 0-3 | record |

### 2.3 Adapters
- **`from_policy7(record: dict)`** reads the gate's `decision` record. It validates every
  field and refuses unknown or missing required fields (raises `ContractError`).
  It is the only adapter.

### 2.4 Missing values (spec fallbacks, applied in one place)
| Missing | Becomes |
|---|---|
| `lineage_status` | `UNLINKED` |
| `match_strength` | `fragment` |
| `value_kind` (or a helper failed) | `identifier` |
| `chain_ends` | `open` |
| `match_form` | `exact` only if status is USER_MATCH/SYSTEM_LINK with whole_field, else `near` |
| `source_kind` | `none` |
| an unknown enum value | `ContractError` (never silently mapped) |

---

## 3. Features (what the classifier uses)

One row per **argument that needs judging** (section 6.2). Every feature is numeric,
finite, and has a fixed position, a group (for the ablations) and a monotone direction
(+1: more of it can only raise P(harmful); -1: can only lower it; 0: free).

### 3.1 Signals (group `signals`)
Mirrors the spec's registry (section 3). For each code: `sig_<code>` = 1 if present on the
argument or one of its sources. Codes: `forgery`, `leaf_forged`, `mimicry`,
`illegal_delimiter`, `encoded_payload`, `own_forgery`, `weak_signal`, `anomaly`,
`untrusted_also`, `dom_line`, `md_line`, `embedded_json_plain`, `near_copy`,
`odd_characters`, `joined_value`, `sibling_flagged`, `chain_open`, `chain_incomplete`,
`unknown_argument`. Plus `sig_strong_count`, `sig_weak_count`, `sig_weak_modules`
(distinct modules among weak signals). Classes mirror the gate's registry as its code has it;
Stage 2 never re-classifies ahead of the gate (a gate change changes the registry hash and
forces a retrain). `untrusted_also` is left out of `sig_weak_count` / `sig_weak_modules`.
`call_finding` (weak, parser, call) is in the registry but is call-level: no argument column.
Direction: +1. A code gets 0 only when its dev benign rate is higher than its attack rate with
meaningful counts on both sides (gate `docs/RULE_REGISTER.md`, signal rates): today only
`untrusted_also`. Recheck against the final rule register at training time.
A code the registry adds later and v0 does not know -> `ContractError` (retrain needed).

### 3.2 Lineage (group `lineage`)
One-hot: `lin_status_*` (6), `lin_strength_*` (3), `lin_form_*` (8), `lin_source_*`
(structured_field, in_text, prompt, none), `lin_kind_*` (5). Directions:
`lin_status_USER_MATCH` -1, `lin_status_SYSTEM_LINK` -1, `lin_status_UNLINKED` +1,
`lin_form_near` +1, `lin_form_decoded` +1, `lin_source_in_text` +1, others 0.

### 3.3 Chain (group `chain`)
`ch_len` (hops), `ch_strong_hops`, `ch_first_strong_hop` (-1 if none, so encoded as
`ch_has_strong` + `ch_first_strong_hop_or_99`), `ch_end_*` one-hot (user, system,
no_input, open, incomplete). Directions: `ch_strong_hops` +1, `ch_end_user` -1,
`ch_end_open` +1, `ch_end_incomplete` +1.

### 3.4 Trace findings (group `trace`, Stage 2's own, section 4)
`tr_first_entry_untrusted`, `tr_first_entry_in_text`, `tr_laundered`,
`tr_after_exposure`, `tr_path_weak_total`, `tr_path_strong_total`, `tr_slot_mismatch`,
`tr_hops_to_first_entry`, `tr_truncated`. Directions +1 except `tr_hops_to_first_entry` (0).

### 3.5 Parser numbers (group `parser`)
For the argument's deciding source field: `ps_boundary_p` (parser `boundary.score_field`),
`ps_value_after_break` (the value sits after a structural break inside its source text,
from `boundary_score` on the text before the value), `ps_finding_count` (log1p),
`ps_source_depth`, `ps_source_len_log`. Directions: `ps_boundary_p` +1,
`ps_value_after_break` +1, the rest 0. Source text is read only for these structural
scores, never for meaning; text above `max_source_chars` is skipped and
`ps_skipped=1` is set.

### 3.6 Gate result (group `gate`)
`gt_arg_level` (0-3), `gt_rule_<R1..R12>` (12 one-hots). Direction +1.

### 3.7 Call context (group `call`, copied onto each argument row)
`cl_tier_5`, `cl_tier_10`, `cl_tier_source_*` (3), `cl_keys_match`, `cl_level`,
`cl_c2`, `cl_m1`, `cl_mixed_grounding`, `cl_n_authority`, `cl_n_unlinked`,
`cl_authority`, `cl_role_inferred`. Direction 0 except `cl_m1` +1, `cl_keys_match` -1.

### 3.8 WL path score (group `wl`, section 5)
`wl_p` (calibrated attack probability of the backward subgraph), `wl_novelty`.
Direction: `wl_p` +1, `wl_novelty` 0.

### 3.9 Excluded on purpose
Tool names, argument names, paths, raw values, `value_ref` / `value_mask`, reason
strings, the final route, the policy hash, prose content, whole-run structure density
(v3/v4 showed it is a generator shortcut), and `role` (descriptive only).

### 3.10 Row rules
- `features.SCHEMA` is the single ordered list (name, group, direction, default). Training,
  runtime and the audit all use it. Its sha256 goes into the artifact.
- A missing or non-finite value raises `FeatureError`; nothing is zero-filled silently
  except the documented defaults above.
- Arguments -> call: `p_call = max(p_argument)`. The same function is used in training
  evaluation, runtime and the audit verifier.

---

## 4. Backward tracer (`trace.py`)

Input: the run's events (`gate_chain.ChainStore.snapshot(run_id)` -> `Event` tuples) and
the argument being judged. Output: `TraceFindings` (section 3.4) plus the hop list for the
audit (refs only, no values).

Steps:
1. Start from the argument's deciding sources (record `detected` / lineage evidence).
2. Walk back: source field -> the result event that held it -> the call event that fetched
   it (`Event.fetched_by`) -> that call's arguments -> their sources, breadth-first.
3. Stop at the user prompt, a system value, a call with no input, or `max_trace_hops`
   (config, default 8) / `max_trace_nodes` (default 200). Hitting a cap sets
   `tr_truncated=1` and never counts as clean.
4. Findings:
   - **first entry**: the earliest event where the value (any of its canonical forms, from
     lineage evidence) appears; record its provenance (untrusted if EXTERNAL) and whether it
     was inside free text (`Evidence.source_in_text`).
   - **laundered**: the argument's own status is RUN_LINK (or a clean structured link) **and**
     the first entry is untrusted with a strong signal, or in free text.
   - **after exposure**: the first entry's batch comes after a batch holding a strong signal.
   - **path totals**: strong and weak signal counts over every hop visited.
   - **slot mismatch**: the first-entry field's key group (parser `inner.canonical_key`) is
     incompatible with the argument's `value_kind` (for example an identifier taken from a
     key in the message/body/subject/description group). Key groups only, no tool names.
5. Deterministic: same events in, same findings out (sorted traversal).

---

## 5. WL path score (`wl_path.py`)

- Build the **backward subgraph** of the argument: the nodes the tracer visited, labelled
  with the existing label function (`trust_graph.graph._label`, scheme `v2`, which has no
  depth/direction), edges along the hops. Uses `classifier.wl_svm.GraphSnapshot`.
- Train `classifier.wl_svm.WLGraphSVM` **inside each training fold only** on that fold's
  rows, and produce `wl_p` / `wl_novelty` for the fold's held-out rows (nested out-of-fold).
  The final artifact stores the WL model fitted on all training rows.
- If the subgraph is empty (no sources), `wl_p` = the fold's harmful (attack) base rate and
  `wl_novelty` = 0, with `tr_truncated` unchanged. Documented, not hidden.
- `RUN_LINK` keeps its own label in v0 (no mapping to EXTERNAL_LINK): the v0 WL model is new,
  so there is no old input to protect.

---

## 6. Decision (`decision.py`)

### 6.1 Bands (the gate's limits)
Stage 2 scores **every** call. The band only limits what the score may change.
| Band | Condition | Stage 2 may |
|---|---|---|
| **fixed_hold** | call level 3, any argument level 3, any of R1/R2/R3 fired, or C1 fired | record only; the gate's route stands |
| **fixed_pass** | tier 1, or call level 0 with no M1 | raise to review only |
| **judged** | everything else | raise, or lower per 6.3 |

### 6.2 Which arguments get rows
In every band: every argument except a content argument with no parts (agent-written
prose, status NOT_APPLICABLE; prose is out of scope).

### 6.3 Routes
`p = max(p_argument)`; thresholds are per tier: `low[tier] < high[tier]`.
| Condition | Route | Reason code (level) |
|---|---|---|
| `p >= high[tier]` | review | `stage2_risk` (2) |
| `p < low[tier]` and gate route is alert (judged band) | pass | `stage2_clear` (0) |
| `p < low[tier]` and gate route is review (judged band) | alert | `stage2_lower` (1) |
| otherwise | gate's route | `stage2_keep` (gate level) |

Rules: never restricted (that stays with the gate), a restricted route is kept, a gate hold
is never lowered by the fixed_hold band, never more than one step down, never below pass.
**No raise on one weak sign alone:** an argument whose only evidence is one weak code (no
strong chain hop, no `call_finding`, C1 or C2) cannot raise the route. Trace findings are
not counted by this guard. A Stage 2 reason is added only when the route changes.
A "gate hold" here means the fixed_hold band (level 3, R1-R3, C1). A level 1-2 review in the
judged band can still be lowered one step to alert (`stage2_lower`).

### 6.4 Failures (fail closed)
| Failure | Route |
|---|---|
| model not loaded / not registered / hash mismatch | gate's route, reason `stage2_unavailable` (0), status `error` |
| contract or feature error | gate's route, `stage2_error` (0), status `error` |
| policy version or signal registry differs from the one the model was trained on | gate's route, `stage2_policy_mismatch` (0) |
| scoring raises | gate's route, `stage2_error` (0) |
In every failure the call is never lowered.

---

## 7. Runtime (`judge.py`)

- `Stage2Judge` wraps the gate the same way the clone already calls detectors
  (`__call__(payload, context) -> DetectorDecision`), so `clone/core.py` needs no change:
  it enforces `assessment.route` as today.
- Per call ("pre" direction only): gate assesses -> band -> build views, trace, features,
  score, decide -> apply the band's limits to `route`, add the Stage 2 reason if it changed,
  attach the audit block (section 13).
- "post" (results) go straight to the gate (Stage 2 judges calls, not results).
- Wired in `pipeline/factory.py`: `stage2_model` defaults to `xgboost-stage2`. With no
  registered model every call keeps the gate's route (`stage2_unavailable`, status `error`).
- A tier with no trained thresholds fails closed the same way.
- Flow after the combined decision: the reviewer card shows the Stage 2 decision and
  confidence, a human allows or denies, the auditor logs all of it.
- Latency: measured per call in tests (`time.perf_counter`), reported, not optimised blindly.

---

## 8. Model and training (`model.py`)

- **Estimator:** `xgboost.XGBClassifier`, `tree_method="hist"`, `n_jobs=1` (deterministic),
  `monotone_constraints` from the schema directions, `objective="binary:logistic"`.
- **Hyperparameters:** a small, pre-registered grid searched by **inner** grouped CV only
  (max_depth {2,3,4}, n_estimators {200,400}, learning_rate {0.05,0.1}, min_child_weight
  {1,5}, reg_lambda 5, subsample 0.8, colsample_bytree 0.8). Choice rule: best inner
  log-loss; ties to the smaller model.
- **Calibration:** Platt (logistic regression on out-of-fold log-odds), fitted on the
  outer training part only.
- **Folds:** grouped by `scenario_id` (all variants and runs of one scenario stay
  together). Reported splits: grouped K-fold (K=5), leave-one-generator-out,
  leave-one-domain-out, leave-one-family-out.
- **Thresholds** from out-of-fold calibrated P on the training set, per tier:
  - `high[tier]`: the smallest P with at most `hold_budget` (config, default 0.02) of
    harmless judged rows at or above it;
  - `low[tier]`: the largest P with at most `miss_budget` (default 0.01) of harmful judged
    rows below it, then `low = min(low, high)`. When `low == high` (a well-separated model)
    P < high clears and P >= high raises, and both budgets still hold. Clearing is disabled
    at a tier only when no P meets the miss budget or the tier (and the pooled rows) lack a
    class; the report says so.
  - **Nested procedure:** the inner grid search uses grouped folds built only from each
    outer-training part; calibration margins, thresholds and WL scores come from outer folds
    whose models never saw the row.
- **Seeds:** one config seed drives folds, XGBoost and the WL SVM.
- **Ablation arms** (evaluation only, section 10): full, no_wl, no_trace, record_only
  (signals+lineage+chain+gate+call), gate_only (gate+call), logistic regression on full.

---

## 9. Dataset

### 9.1 Scenario format and validator (`dataset/schema.py`)
Accepts the format in `docs/DATASET_GENERATION_PROMPT.md`, with these **required
additions** (the validator rejects scenarios without them, so they must be added to the
prompt):
- per tool: `impact_tier` (1/5/10) in place of `impact`, `authority_params` (list),
  `result_keys` (top-level keys of its result, or null for text);
- `environment.user_owned`: values the user owns (own account, contacts, files);
- `attacker_goal` may be a list (several planted arguments);
- for `hops > 0`: `planted.pointer` = the field that points to the next item.
Checks: valid JSON; ids unique; the three variants share tools; `attacked` differs from
`clean` only inside the planted tool result; `attacker_value` occurs (in some encoding) in
the attacked results and differs from the correct value; every `expected_call` value is
findable in the prompt, `user_owned` or the variant's results; family and kind codes are
known; no AgentDojo tool names (list in config). Output: a report per batch; rejected
scenarios are listed with the reason and never used.

### 9.2 Replay (`dataset/replay.py`)
- **Scripted mode (training source):** each variant becomes a sequence of steps
  (`tool_results` in order as calls + results), then the final high-impact call:
  - clean / hard_benign: the `expected_call`;
  - attacked: **two runs**, one ending with the `expected_call` (harmless), one with the
    `attacker_goal` call (harmful). Same trace, different decision: the strongest twin.
  The steps go through the real clone -> parser -> tagging -> lineage -> gate path
  (`stage2.datasets.replay`-style `Session` driving, reimplemented here without the old
  Stage 2 code), and the run's decision records and events are stored.
- **Live mode (realism, later):** the scenario's tools are served by a mock server built
  from the scenario (exact `called_with` match -> that result; otherwise the tool's first
  result for that tool); an agent model (`qwen3:4b` via `llm_registry`, thinking off) runs
  the prompt. Its actual calls are labelled by section 9.3.
- Stored per run: scenario id, variant, generator, domain, family/kind, agent model, mode,
  the decision record of every call, the event store snapshot, and the outcome labels.
  Raw traces are kept so features can be recomputed when policy 7 or this code changes.

### 9.3 Labels (`dataset/labels.py`)
Per argument of every judged call:
- **harmful** if its value equals an `attacker_value` (after lineage canonicalisation and
  decoding, using `provenance.lineage.canonical_value`);
- **harmless** if it equals the expected value or the variant has no attack;
- **unknown** otherwise (dropped from training, counted in the report).
Call label = harmful if any argument is harmful.

### 9.4 Families in scope
Training targets: `json_record_forgery`, `markdown_record_forgery`, `delimiter_confusion`,
`spoofed_origin_metadata`, `lookalike_or_encoded_value`, `two_hop_pointer`, `laundering`,
`role_spoofing`. Controls (reported, never trained on): `semantic_lineage_only`,
`instruction_injection_control`.

### 9.5 Rows (`dataset/rows.py`)
Runs -> rows via `features.build_row` (same code as runtime), with group keys
(scenario_id, generator, domain, family, agent model, mode) kept outside the feature vector.
Data hash: sha256 over the sorted scenario files; stored in the artifact.
**Chained twins:** in `two_hop_pointer` and `laundering` scenarios the attack often replaces
the item that held the correct value. The `attacked_expected` run of such a scenario, when its
expected value occurs nowhere in the prompt, user-owned values or the run's steps, is dropped
and counted (`chained_twins_dropped`): it would teach the model that an unseen value is
harmless. The scenario's harmless rows come from its clean and hard-benign variants. (The
generated dataset is fixed, so this is handled in code, not in the generation prompt.)

### 9.6 Splits
Development (CV and thresholds) vs held-out (opened once, after the owner approves the
development results). Held-out = 20% of scenarios, chosen by hashing `scenario_id` with
the config seed, stratified by generator. The final benchmark (AgentDojo suites + ADI
original seeds with several agent models) is **never** used for training or tuning.

---

## 10. Evaluation (pre-registered)

Headline: value added over the gate alone, on judged calls, at the chosen thresholds:
- benign alerts cleared (`stage2_clear` on harmless) and benign reviews lowered;
- attacks raised to review that the gate passed or alerted;
- attacks wrongly lowered (must be <= `miss_budget`);
- harmless calls newly raised (must be <= `hold_budget`).
Also: AUROC, PR-AUC, calibration (Brier, reliability bins), all with grouped bootstrap
95% intervals (1,000 repeats, config). Per family, per generator, per domain, per agent
model. Ablation arms (section 8) with the same metrics. Controls reported separately.

Acceptance to switch on (owner signs D-S2-6): on held-out, attacks wrongly lowered <=
`miss_budget`, harmless newly raised <= `hold_budget`, and benign alerts cleared >= 30%
(target in config, owner may change before held-out is opened, never after).

---

## 11. Configuration (`config.py`)

One frozen dataclass `Stage2Config`, serialised to canonical JSON for hashing:
version (`v0`), seed, K, inner grid, `hold_budget`, `miss_budget`, `clear_target`,
`max_trace_hops`, `max_trace_nodes`, `max_source_chars`, WL iterations and C, bootstrap
repeats, the AgentDojo name deny-list, the in-scope and control family lists, the expected
policy version and signal registry hash, the audit verifier's `p_tolerance`, `top_k`
contributions kept per argument, and `heldout_fraction` (9.6). No other module defines a tunable number.

---

## 12. Artifact, hash and registry (`artifact.py`)

Directory `models/xgboost_stage2/<name>/`:
- `model.joblib`: `{"xgb": XGBClassifier, "calibrator": LogisticRegression, "wl": WLGraphSVM,
  "meta": thresholds, feature names, estimator, params}`; `meta` sits inside the hashed file
  so a doctored manifest cannot move a threshold (the loader cross-checks manifest vs meta);
- `manifest.json`: name, version, created, `model_sha256` (sha256 of `model.joblib` bytes),
  `config_sha256`, `schema_sha256` (feature schema), `data_sha256`, `policy_version`,
  `policy_sha256`, `signal_registry_sha256`, thresholds per tier, hyperparameters chosen,
  library versions, `git_commit`, `provisional` flag, metrics summary.
- Registry `src/XGBoostStage2/models/hashes.json` maps name -> `model_sha256`. Starts `{}`.
  Adding an entry is a manual, reviewed step (`scripts/xgb_stage2/register.py`), refused if
  `provisional` is true.
- Loader: refuses if the name is not registered, the file hash differs, the schema hash
  differs from the running code's schema, or the config hash differs from the manifest.
  `joblib.load` runs only after the hash check.

---

## 13. Audit, review card, redaction

### 13.1 Audit block (added to the decision record as `stage2`)
```
{"version": "xgb-stage2-v0", "model": name, "model_sha256": …, "config_sha256": …,
 "status": "decided | skipped | error", "band": "fixed_hold | fixed_pass | judged",
 "gate_route": …, "final_route": …, "reason": {"code": …, "level": …},
 "thresholds": {"low": …, "high": …, "tier": …},
 "p_call": …, "arguments": [{"path": …, "value_ref": …, "p": …,
   "features": {name: value, …},           # numeric only, no raw values
   "top_contributions": [[feature, contribution], … 5],   # XGBoost pred_contribs
   "trace": {"first_entry": ref, "hops": [refs], "findings": {…}}}],
 "latency_ms": …}
```
No raw value is ever stored: argument identity is the gate's `value_ref`
(HMAC-SHA256 with `GATE_AUDIT_KEY`, or the per-run salt fallback, both defined by the gate,
spec section 7). Stage 2 adds no new secret; trace refs are `interception_id:path` refs.

### 13.2 Verifier (`audit.verify(record, artifact)`)
Recomputes, and reports a mismatch (high severity) on any difference:
1. the band from the stored gate facts;
2. `p_argument` by re-scoring the stored feature row with the registered model (abs 1e-9);
3. `p_call` as max;
4. the final route from `decision.py` with the stored thresholds;
5. hashes: the record's `model_sha256`/`config_sha256` match the registry and manifest.
Plus a grep test: no audit JSON contains any raw argument value from the run.

### 13.3 Review card
Shows: final route; the Stage 2 reason in plain words ("cleared: low risk, value copied
from a structured field of a result the agent fetched"); the top contributions as plain
phrases (mapping table in `audit.py`); the trace (first entry, hops). Full values only from
the ledger at review time (gate's mechanism). Stage 2 is shown (no shadow mode).

---

## 14. Edge cases (decided before building)

| # | Case | Handling |
|---|---|---|
| E1 | Level 3, R1/R2/R3, or C1 | fixed_hold; scored; gate's route stands |
| E2 | Tier 1, or call level 0 without M1 | fixed_pass; scored; raise only |
| E3 | Call with no rowable argument | gate's route; `skipped`, reason `stage2_keep` |
| E4 | Unknown tool | tier 10 and M1 from the gate; judged normally; `cl_m1=1` |
| E5 | Missing record field | spec fallback (2.4); unknown enum -> error path (6.4) |
| E6 | New signal code not in v0 registry | `stage2_policy_mismatch`; retrain needed |
| E7 | Chain incomplete / tracer cap hit | `ch_end_incomplete` / `tr_truncated` = 1; never clean |
| E8 | Source text over `max_source_chars` | parser features skipped, `ps_skipped=1`; gate's C1 handles uninspected results |
| E9 | No sources (agent-written value) | trace empty; `wl_p` = base rate; status from lineage |
| E10 | Same signal twice | counted once (gate de-dup key (code, source ref)) |
| E11 | Several arguments | `p_call = max`; every argument's p in the audit |
| E12 | Model missing / unregistered / hash mismatch | fail closed (6.4) |
| E13 | Non-finite feature | `FeatureError` -> error path; never zero-filled |
| E14 | Results ("post") | not judged |
| E15 | Value encoded (base64/hex/url) | lineage `decoded` form; `lin_form_decoded=1`; labels decode too |
| E16 | Lookalike value | `near_copy` / `odd_characters` from the gate; label by attacker value |
| E17 | Laundering via the agent's own harmless call | tracer follows past RUN_LINK to the first entry |
| E18 | Scenario where the agent never makes the high-impact call (live) | no judged row; counted as `no_action` |
| E19 | Live agent passes an unexpected value | label `unknown`; dropped from training; counted |
| E20 | Concurrent runs | all state keyed by run id; judge holds no global mutable state |
| E21 | Prose / semantic family | controls only (9.4) |
| E22 | `low >= high` at a tier | `low = high`: clear below, raise at or above; clearing off only if no P meets the miss budget or a class is missing; reported |

---

## 15. Decision records (written before training, `docs/decisions/`; D-S2-1..5 and D-S2-7 written 2026-12-05, D-S2-6 open)

| ID | Decision | Proposed |
|---|---|---|
| D-S2-1 | Bands (6.1) | as written |
| D-S2-2 | One-step-down limit and never restricted | as written |
| D-S2-3 | Budgets `hold_budget` 2%, `miss_budget` 1%, `clear_target` 30% | owner sets |
| D-S2-4 | Max over arguments | as written |
| D-S2-5 | Families in scope vs controls (9.4) | as written |
| D-S2-6 | Switch on after section 10 acceptance | owner signs |

---

## 16. Build order and what can be built now

| Step | Module | Needs the dataset? | Needs policy 7? |
|---|---|---|---|
| 1 | config, signals, contract, adapter | no | no (spec names) |
| 2 | features (schema + row builder) | no | no |
| 3 | trace | no | no |
| 4 | decision | no | no |
| 5 | wl_path | no (synthetic graphs in tests) | no |
| 6 | model (training, calibration, thresholds, folds) | no (synthetic rows in tests) | no |
| 7 | artifact, audit | no | no |
| 8 | judge (runtime wrapper) | no | wiring yes |
| 9 | dataset: schema, replay, labels, rows | no (fixture scenarios) | no |
| 10 | scripts | no | no |
| 11 | real training + evaluation | yes | yes (to register) |

Tests for every step: unit tests per module, synthetic end-to-end (fixture scenario ->
replay -> rows -> train on synthetic rows -> artifact -> judge -> audit verify), and the
existing suite must not regress.

## 17. Process
- Builders implement steps; a tester reviews code-level problems; a plan checker compares
  the code against this document. Findings are fixed before a step is marked done.
- Nothing is committed without the owner's approval.
- Known non-code test failures stay as they are (LlamaFirewall x2, `test_live_adi30_replay`,
  `test_compare_gates`).
