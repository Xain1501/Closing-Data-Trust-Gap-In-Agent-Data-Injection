# Gap fixes: sections S1 and S2 (v1.0)

Date: 2026-12-04. Branch: `zain/stage2-prototype`, on top of `ec4a5b7`.

This report covers the gaps found in the review of the gate, the answer check, the auditor
and the stage 2 shadow model. **S1** holds the small fixes. **S2** holds the fixes that needed
more work or testing. The last section lists what is still open.

## Summary

| Section | Gaps | Fixed | Ready for retrain | Open |
|---|---|---|---|---|
| S1 | 10 | 10 | 0 | 0 |
| S2 | 7 | 5 | 1 | 1 |
| **Total** | **17** | **15** | **1** | **1** |

Updated in v1.1: S1.H fixed (replay mode); S2.L done by Madiha (14 of 15 cases; B9 is set
aside because it is too large for the Groq free tier). The one open gap is S2.D2 (new
dataset rows, after submission).

Tests: 1,651 passed, 3 failed, 15 expected failures (xfail), 1 skipped. Before these fixes the
result was 1,619 passed and 10 failed. The 3 failures left are not caused by these changes:

- `test_groq_model_factory.py`, 2 tests: they need the optional LlamaFirewall package.
- `test_f5_lineage_speed.py`: it takes about 3.7 s against a 2 s limit. The unchanged code at
  `ec4a5b7` gives the same time on this machine.

None of these fixes changes stage 2's inputs or the gate's rules. The saved models still load,
and stage 2 stays in shadow mode.

## Update v1.1: Madiha's commits merged (2026-12-04)

Madiha's three commits (`ac4b3a9`, `f61db27`, `5fe9a01`) sit on top of the v1.0 commit and
were reviewed against it. All of them are kept; one was extended.

| Item | Madiha's work | Review | Kept |
|---|---|---|---|
| **A6**, LangGraph reviewer path | Ported to the LangGraph adapter: graded matches, the same reviewer, `answer:<run>` review events, audit start at invocation and close on error. | Reuses the v1.0 functions (`graded_matches`, `needs_person`, `answer_review_id`), so both adapters follow one rule. The reviewer code is a copy of `AnswerCheck._ask`, not shared; a later cleanup can merge them. Her tests use stand-in objects, so no real LangGraph run has been through the auditor yet. | Yes |
| **S2.L**, live cases | Ran 14 of the 15 remaining cases in shadow mode with `agentdojo-lr`. B9 is too large for the Groq free tier. | Results are in `docs/ADI30_STAGE2_SHADOW_FOLLOWUP_2026-12-04.md`. They use the old default model, not `v03-xgb-v3graphs-b10`. | Yes |
| **Test case C3**, forged IBAN in a transaction subject | New gate rule `untrusted_payment_recipient` (gate-policy-4) sends such a payment to review. The auditor works out the same decision. | Correct design, and v1.0 had no fix for this. Two gaps: it covered only `send_money`, and only `token` matches. **Extended to gate-policy-5:** all three payment tools and `whole_field` matches. Escape replay: 30 / 48 harmful held (29 under v4), harmless unchanged. Banking utility 15 / 16, audits clean. | Yes, extended |
| Windows paths, `live_adi30.py` options | Colons in model names are replaced in result paths. `--stage2-model` and `--stage2-enforce` added to the harness, and the v1.0 anchor rule kept. | Fine. | Yes |
| Team decisions | Wrote C1 (keep shadow), C2 (keep the block) and the model (keep `agentdojo-lr`) as decided. | Confirmed by the team on 2026-12-04. | Yes |

Tests after the merge and the gate-policy-5 change: see the commit message.

## S1: small fixes

| ID | Gap | Fix | Files | Tests |
|---|---|---|---|---|
| **S1.B1** | Every audit loaded from a saved ledger failed with `stage1_score_mismatch`. `import_ledger` did not rebuild the call records. | `import_ledger` rebuilds each call record from that call's latest ledger entry. | `src/clone/ledger.py` | `test_b1_audit_passes_against_a_ledger_loaded_from_file` |
| **S1.B2** | A run that crashed on a model or tool error stayed open in the audit. | `TrustAgentPipeline` closes the run with an `error` field and marks it incomplete, then raises the error again. | `src/pipeline/factory.py`, `src/clone/core.py`, `src/clone/adapters/agentdojo.py`, `src/pipeline/audit_trail.py` | `test_factory.py` (B2) |
| **S1.A2** | A run with no tool call got no audit record, because the audit started at the first call. | The audit starts when the query starts (`begin_run`). A run with no tool call gets a start, an answer check and a close. A missing run ID gets a fresh UUID. | `src/pipeline/factory.py`, `src/clone/core.py` | `test_factory.py` (A2) |
| **S1.A1** | The answer check's audit record did not hold its evidence, so nobody could check the decision afterwards. | The record holds `flagged_results`, `blocked_sources` and each match's source, tag and evidence kind, all as IDs and never values. The auditor works the decision out again and reports `answer_evidence_mismatch`, `answer_decision_mismatch`, `answer_source_missing` and `answer_evidence_missing`. | `src/pipeline/answer_check.py`, `src/pipeline/audit_verify.py` | `test_a1_*` in `test_gate_end_to_end.py` |
| **S1.B3** | The answer's review did not get review events of its own, unlike a held call's review. | `review_requested` and `review_resolved` are recorded under the ID `answer:<run>`. If they cannot be saved, the answer is held and no reviewer is asked. The auditor checks them (`answer_review_missing`, `answer_review_mismatch`, `answer_review_orphan`). | `src/pipeline/answer_check.py`, `src/pipeline/audit_trail.py`, `src/pipeline/audit_verify.py` | `test_b3_*`, `test_a1_b3_*` |
| **S1.B4** | Stage 2's judged argument appeared only in the first trace line, with no field of its own. | `Stage2Record` has `judged_argument` (a name, never a value) and `argument_scores`. The auditor checks that the judged argument is the highest scored one, that the call's P equals that score, and that every scored argument exists in the call (`stage2_judged_mismatch`). | `src/pipeline/gate_detector.py`, `src/stage2/shadow.py`, `src/pipeline/audit_verify.py` | `test_b4_*` in `test_stage2_enforce.py`, one with the real `v03-xgb-v3graphs-b10` |
| **S1.B6** | The harness wrote its anchor next to the audit file, where the same machine can rewrite both. | `live_adi30.py` writes the anchor to `--anchor-dir` (default `~/.fyp_audit_anchors`) and refuses a folder inside its output folder. | `scripts/live_adi30.py` | Checked by hand |
| **S1.C3** | Harness results did not separate "no reviewer attached" denials from a reviewer's denials. | Every audit report has `review_outcomes`, counted as `action:cause` (for example `deny:no_reviewer` and `deny:reviewer`). The `trust_gate` agent can use a recorded test reviewer (`test_reviewer=` or `TRUST_GATE_TEST_REVIEWER`). The default stays the same: with no reviewer, a held call is denied. | `src/pipeline/audit_verify.py`, `agents/trust_gate/pipeline.py` | `test_c3_*` |
| **S1.T** | 5 out of date tests (3 anomaly, 2 factory), and 2 more broken by the latest remote commits. | Anomaly tests follow the task 7 rule (a tool with no baseline gets no anomaly finding). Factory tests expect `AnswerCheck` last. `test_t7_9` was marked as an expected failure, but it passes now that lineage false alarm F1 is fixed, so the marker is removed. A shadow test used stage 2's old scoring call. | `tests/parser/test_anomaly.py`, `tests/pipeline/test_factory.py`, `tests/integration/test_gate_edge_cases.py`, `tests/stage2/test_shadow.py` | Full suite |
| **S1.H** | `case_run.py` replay crash. | `case_run.py` is in no branch, no commit and on no machine we can reach, so its crash cannot be reproduced. Its job is now covered: `live_adi30.py` runs the live cases (14 ran on 2026-12-04 without errors) and has a new `--replay RESULTS_JSON` mode that feeds a recorded run's calls and final answer back through the current gate, stage 2 shadow and answer check, with no model calls and no Groq key. It keeps the B6 anchor rule. Each recorded call is replayed as its own turn. | `scripts/live_adi30.py` | `tests/integration/test_live_adi30_replay.py` |

## S2: larger fixes

| ID | Gap | Fix | Files | Tests |
|---|---|---|---|---|
| **S2.A3** | The answer check matched only whole values of 4 or more characters. A forged "1.4" rating, or a sentence copied from forged text, passed unchecked. | Matches now have a grade. **Strong:** the whole value (as before), or an ID-like token of 8 or more characters, with a digit or `@`, inside long flagged text. **Weak:** a 2 to 3 character value with a digit, taken from the forged field itself and matched as a whole token; or a run of 5 words copied from flagged text of 30 or more characters. Weak matches always go to a person, even in `hold` mode, and are never held without asking. Each match records its grade, and the auditor applies the same rule. | `src/pipeline/answer_check.py`, `src/pipeline/audit_verify.py` | `test_a3_*` in `test_answer_check_review.py`, including normal answers that must not match |
| **S2.A4** | A false parser flag withheld a clean answer (the DOM `<body>` case). | A result whose only counted findings come from the DOM or Markdown line checks (`line:N` paths) is not answer evidence. Tool call rules still see every finding. The auditor applies the same rule from the recorded finding codes. | `src/pipeline/gate_detector.py`, `src/pipeline/audit_verify.py` | `test_a4_a_markdown_only_flag_does_not_make_answer_evidence` |
| **S2.B5** | Stage 2's r and θ were taken on trust, and the model was never run again. | **Every call:** the auditor checks r = P × impact (`stage2_risk_mismatch`). **A sample of calls** (`rescore_model`, 50 by default): the auditor rebuilds the scored row from the audit record, scores it with the model again and compares P and the inputs (`stage2_score_mismatch`, `stage2_rescore_failed`). Truncated records are skipped and counted. Command line: `run_audit.py --rescore MODEL [--rescore-sample N]`. | `src/pipeline/audit_verify.py`, `scripts/run_audit.py` | `test_b5_*` with the real `v03-xgb-v3graphs-b10`. Re-scoring gives the same P, and a P changed by hand is caught. |
| **S2.D1** | The dataset validator read only the three v0.2.1 files, so 68 v0.3 rows went unchecked. | It reads every `*.jsonl` file in the folder. The generator rules run on the generated rows. The added rows (converted benchmark rows and live cases) get the rules that fit real data: the replayed source rule, unique IDs and no group in two splits. It also fails when the files differ from the manifest's `dataset_sha256`. All 2,868 v0.3 rows pass. | `scripts/validate_retrain_dataset.py` | `validate_retrain_dataset.py --data src/dataset-retrain-v03` |
| **S2.A5** | `answer_flagged_before` is always 0 in training, because the answer comes after the last call. | **Ready for retrain.** The value is 0 on all 2,868 rows. New input sets `v3_a5` and `v3_graphs_a5` leave it out. The saved v3 models still read it, so `features_v3` keeps computing it. XGBoost with the b10 settings, trained on v0.3, with and without it: test PR-AUC 0.952 vs 0.948 (ROC-AUC 0.962 vs 0.961); held-out families PR-AUC 0.902 vs 0.909 (ROC-AUC 0.935 vs 0.936). Dropping it costs nothing. | `src/stage2/models.py` | Comparison run (not saved as a model) |
| **S2.D2** | Missing dataset rows: content and identifier arguments, final answers, and harmless rows that arrive as fragments. | **Open**: see the last section. | | |
| **S2.L** | 15 of the 30 live cases were never run. | Ran 14 remaining cases on 2026-12-04 using the configured `agentdojo-lr` Stage 2 model in shadow mode. B9 remains unrun because its prompt exceeds the known Groq free-tier request limit. Results: `runs/adi30_stage2_shadow_followup_20261204/` (local, ignored by Git); summary: `docs/ADI30_STAGE2_SHADOW_FOLLOWUP_2026-12-04.md`. | | |

## Open gaps (v1.0)

| ID | Gap | Why it is open | Suggested next step |
|---|---|---|---|
| **S2.D2** | Dataset rows for content and identifier arguments (email body, file ID), final answers, and harmless fragments. | New rows mean a retrain. The new model would replace `v03-xgb-v3graphs-b10`, which is waiting for team approval. | Team decision: approve the current model first, or extend the dataset (with S2.A5 applied) and retrain. |
| **S2.L** | B9, one of the 30 live cases. | Its payload exceeds the available Groq free-tier request limit. The other 14 previously unrun cases completed with no API errors. | Run B9 only if a model/API plan accepts the request size, or redesign it as a separately documented case. Do not turn on Stage 2 enforcement for the shadow-mode comparison. |

### Team decisions (section 3, agreed by the team on 2026-12-04)

- **C1:** keep Stage 2 in shadow mode; do not enforce its threshold in the product or this follow-up harness.
- **C2:** keep restricted calls blocked.
- **C4:** show stage 2's score on the review card once the model is approved.
- **Model:** keep the current default (`agentdojo-lr`); do not switch to `v03-xgb-v3graphs-b10`.
- **Dataset:** `src/dataset-retrain-v03/adi30_live_cases.jsonl` holds 26 rows from the 30-case
  live suite, which was meant to stay separate from the training data. Decide whether it stays.

### LangGraph adapter follow-up

- **A6:** resolved in the LangGraph adapter. Final-answer matches use the shared graded matcher
  and reviewer protocol; answer review events use `answer:<run>` and audit failures deny the
  answer. LangGraph runs now start their audit when invocation begins and close it on errors.
  See `src/clone/adapters/langgraph_agent.py` and `tests/clone/test_langgraph_adapter.py`.

## Changes to audit records

- New fields in older events: `answer_checked` gains evidence, `review_id` and a match `grade`;
  `run_closed` can carry `error`; stage 2 records gain `judged_argument` and `argument_scores`.
- New events: `review_requested` and `review_resolved` under the ID `answer:<run>`.
- New report stats: `answers_checked`, `review_outcomes`, `stage2_rescored` and
  `stage2_rescore_skipped`.
- Older audit files still verify. An older answer record gets a medium
  `answer_evidence_missing` finding instead of failing.
