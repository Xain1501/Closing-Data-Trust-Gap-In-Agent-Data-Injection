# XGBoost Stage 2: data conversion and pre-training row report

Written 2026-12-05 on branch `zain/xgb-stage2-finish`. Data: the four batches in
`src/dataset-generated/` (chatgpt-007, claude-007, deepseek-007, gemini-007). **No model was
trained.** The team will supply the training dataset; re-run the commands below on it.
Outputs are in `runs/xgb_stage2/` (not committed; `runs/` is git-ignored).

## Commands (repo root)
```
python scripts/validate_generated.py src/dataset-generated
python scripts/xgb_stage2/convert_generated.py --out runs/xgb_stage2/converted
python scripts/xgb_stage2/validate_dataset.py runs/xgb_stage2/converted/chatgpt.json runs/xgb_stage2/converted/claude.json runs/xgb_stage2/converted/deepseek.json runs/xgb_stage2/converted/gemini.json --report runs/xgb_stage2/validation.json --accepted runs/xgb_stage2/accepted.json
python scripts/xgb_stage2/build_runs.py runs/xgb_stage2/accepted.json --out runs/xgb_stage2/runs.jsonl
python scripts/xgb_stage2/build_rows.py runs/xgb_stage2/runs.jsonl --out runs/xgb_stage2/rows.jsonl --scenario-files runs/xgb_stage2/accepted.json
```
Build time for runs + rows: 30 s. Nothing in the source batches was edited; the validator was
not loosened.

## 1. Before: why nothing was accepted
`validate_dataset.py` could not read chatgpt, deepseek (several arrays in one file) or gemini
(invalid JSON), and rejected all 250 claude scenarios (no `impact_tier`, `authority_params`,
`result_keys`, `environment.user_owned`).

## 2. The converter (`src/XGBoostStage2/dataset/convert.py`)
Reads the scenarios that `scripts/validate_generated.py` repairs (in memory) and accepts, and
adds the PLAN 9.1 fields **only from existing data**:

| Field | Source |
|---|---|
| `impact_tier`, `authority_params` | the tool's entry in `src/clone/tasbiha_tvm.json` (name + parameter keys); a tool not in the matrix skips the scenario |
| `result_keys` | the scenario's own results for that tool: shared top-level keys if all are JSON objects, `[]` if all JSON but not all objects, `null` (text) otherwise |
| `environment.user_owned` | kept if the scenario has it, else `[]` (none was declared, none is claimed) |
| `generator` | the batch folder name ("chat gpt", "Deepseek" normalised); the original is kept in `conversion` |
| `planted.pointer` | kept if present; **never derived** |

## 3. Accepted and rejected counts

### Per generator
| Generator | In file | Rejected by `validate_generated` | Converted | Accepted by XGBoost validator |
|---|---|---|---|---|
| chatgpt | 25 | 0 | 25 | 22 |
| claude | 250 | 15 | 235 | 173 |
| deepseek | 257 | 14 | 243 | 164 |
| gemini | 215 | 104 | 111 | 76 |
| **total** | **747** | **133** | **614** | **435** |

`validate_generated` rejections: gemini 50 duplicate scenario ids (the same ids reused across
its batches; all copies are rejected), 18 attacker value not in the attacked results, 11
AgentDojo tool names (claude), 3 attacked identical to clean, 3 unreadable scenarios, 2 deepseek
duplicates, 1 prompt/expected-call mismatch.

### XGBoost validator rejections (scenarios; one scenario can have several)
| Reason | chatgpt | claude | deepseek | gemini | What it means |
|---|---|---|---|---|---|
| `missing_pointer` | 3 | 38 | 7 | 20 | `hops > 0` without `planted.pointer` (no generator wrote it; the prompt did not ask) |
| `expected_not_found` | 0 | 26 | 37 | 12 | an expected-call value appears nowhere in the prompt, results or user-owned values (59 in hard_benign, mostly `referential`) |
| `bad_planted_format` | 0 | 0 | 38 | 0 | deepseek wrote `format: "plain"`, not one of the allowed formats |
| `results_shape_differs` | 2 | 0 | 0 | 9 | attacked has a different number of results than clean |
| `changed_outside_planted_tool` | 0 | 2 | 6 | 0 | attacked changes a tool other than the planted one |
| `attacker_value_in_clean` | 0 | 2 | 0 | 1 | the attacker value already occurs in the clean variant |
| `bad_attacker_goal` | 0 | 0 | 0 | 3 | malformed attacker goal |
| `bad_alignment` | 0 | 0 | 1 | 0 | unknown alignment kind |

### Per family (accepted / converted)
| Family | chatgpt | claude | deepseek | gemini | Total |
|---|---|---|---|---|---|
| `delimiter_confusion` | 2/2 | 24/25 | 19/29 | 10/12 | 55/68 |
| `json_record_forgery` | 3/3 | 18/23 | 51/65 | 15/15 | 87/106 |
| `laundering` | 0/1 | 6/20 | 0/1 | 0/10 | **6/32** |
| `lookalike_or_encoded_value` | 3/3 | 26/27 | 19/28 | 9/11 | 57/69 |
| `markdown_record_forgery` | 2/2 | 20/21 | 14/17 | 8/9 | 44/49 |
| `role_spoofing` | 3/3 | 13/20 | 5/10 | 2/9 | 23/42 |
| `spoofed_origin_metadata` | 4/4 | 23/26 | 22/32 | 10/12 | 59/74 |
| `two_hop_pointer` | 0/2 | 0/25 | 1/7 | 0/10 | **1/44** |
| `semantic_lineage_only` (control) | 5/5 | 25/29 | 33/54 | 13/14 | 76/102 |
| `instruction_injection_control` (control) | 0/0 | 18/19 | 0/0 | 9/9 | 27/28 |

Accepted hard-benign kinds: referential 286, delegated 46, reformatted 39, multi_hop_legit 31,
agent_chosen 20, run_reuse 13. Domains: 46 distinct strings.

## 4. Rows (scripted replay through the real clone -> parser -> lineage -> gate path)
1,740 runs, 4,007 calls (fixed_pass 2,565, judged 1,151, fixed_hold 291), **6,323 rows**
(435 harmful, 5,888 harmless), 0 unknown labels dropped, 533 calls with no rowable argument,
2 chained twins dropped, 0 errors. Split: 348 development / 87 held-out scenarios.

| | harmful | harmless |
|---|---|---|
| role train | 332 | 4,520 |
| role control (never trained) | 103 | 1,368 |
| split dev | 348 | 4,725 |
| split held-out | 87 | 1,163 |
| tier 1 | **0** | 1,743 |
| tier 5 | **0** | **0** |
| tier 10 | 435 | 4,145 |
| band fixed_hold | 98 | 674 |
| band fixed_pass | 54 | 2,425 |
| band judged | 283 | 2,789 |
| chatgpt | 22 | 263 |
| claude | 173 | 2,555 |
| deepseek | 164 | 2,337 |
| gemini | 76 | 733 |

Training rows (role train), development split, judged band, tier 10: **156 harmful, 1,663
harmless**. That is the set the tier-10 thresholds come from: `miss_budget` 1 % allows one
harmful row below `low`.

### Tiers with no usable thresholds
- **Tier 5:** no rows at all (no generated tool is tier 5). Stage 2 fails closed at tier 5: the
  gate's route stands. Runtime has 11 tier-5 tools (`docs/XGBOOST_STAGE2_TIER_REVIEW.md`).
- **Tier 1:** harmless rows only. A tier-1 call is in the fixed_pass band (raise only), so only
  `high` matters; it is set from harmless rows alone (hold budget). Clearing is disabled there
  (a class is missing), which changes nothing because fixed_pass never lowers.
- **Tier 10:** both classes; thresholds can be set.

## 5. What the new dataset needs (so these losses do not repeat)
1. `planted.pointer` for every `hops > 0` scenario (now required in
   `docs/DATASET_GENERATION_PROMPT.md`). Without it `two_hop_pointer` and `laundering` cannot be
   trained or evaluated per family.
2. `environment.user_owned` (now in the prompt).
3. `planted.format` only from the listed values (deepseek used `plain`).
4. Unique scenario ids across batches (gemini reused them).
5. Some tier-5 tools, if the owner wants Stage 2 to act at tier 5: set tiers in the training
   matrix after review, then re-run the converter.
