# XGBoost Stage 2: proposed decisions before training (team sign-off needed)

Written 2026-12-05 on branch `zain/xgb-stage2-finish`, from a working session between Zain and the
build agent (Claude). **Status: PROPOSED. Nothing in this document has been applied, and no model
has been trained.** Every decision below was taken by Zain alone, so the team must confirm it
before anyone trains. Reason: training on this dataset is a one-way step (section 2).

How to confirm: tick the box next to each decision in section 8 (or comment on the commit/PR) with
your name. If you disagree, write what you want instead; nothing is applied until every box is ticked.

Related documents: `docs/XGBOOST_STAGE2_HANDOVER.md` (where the work stands),
`docs/XGBOOST_STAGE2_DATA_REPORT.md` (data counts), `docs/XGBOOST_STAGE2_TIER_REVIEW.md` (every tool
and its tier), `docs/decisions/D-S2-1..7` (decisions already written).

---

## 1. Where things stand

- All the work that does not need training is done and pushed on `zain/xgb-stage2-finish`
  (the auditor now re-checks every Stage 2 decision, the data converter, the LangGraph test, the
  end-to-end proof script, decision notes D-S2-1..7). Nothing failed in the full test run that was
  not already failing before XGBoost was added; 37 old failures now pass.
- **Dataset.** Madiha's push of 2026-12-05 ("data", commit `953b6f9`) is the dataset: four batches in
  `src/dataset-generated/` (ChatGPT, Claude, DeepSeek, Gemini). `src/dataset-retrain/claude-007.json`
  (commit `f591b3f`) is a byte-for-byte copy of the Claude batch. **This is the final dataset: it took
  a long time to get, and the team cannot generate a full new one.** Section 7 describes the only
  extra generation we might ask for (a small tier-5 top-up), and it is optional.
- From that dataset: 747 scenarios in the files → 614 survive Madiha's checker → **435** pass the
  XGBoost checker → 6,323 training rows (435 harmful). Full breakdown in the data report.

## 2. Why we must not train before the team agrees

Training itself can be repeated, but three things around it cannot be undone:

1. **The held-out test set can only be looked at once.** 20 % of the scenarios (87 now) are kept
   aside and never used for training. They give the one honest score of the model. Once anyone has
   seen the model's score on them, they are "used": changing anything afterwards and measuring again
   would make the score dishonest. This is about the data, not about git: doing it on a separate
   branch does not help. Since there will be no new data, we get exactly one honest score.
2. **The model is tied to the exact gate rules.** The trained model stores a fingerprint of
   `src/pipeline/gate_policy.py`. If the gate rules change after training, Stage 2 switches itself off
   (`stage2_policy_mismatch`) until it is retrained. Today our gate rules match `zain/gate-policy-7`
   exactly.
3. **Registering the model** (writing its fingerprint into `src/XGBoostStage2/models/hashes.json`)
   is what makes it run in the real pipeline. That needs approval.

Work on development data only (training, checking, adjusting settings) is safe and can be repeated,
because it never touches the held-out set.

## 3. The data problems found, and the proposed decision for each

### D-T1. Gemini reused scenario IDs: recover the scenarios by giving each copy its own ID
- **Problem.** Gemini reused 50 scenario IDs across its batches, so 100 scenarios share 50 IDs.
  Madiha's checker (`scripts/validate_generated.py`) rejects every copy of a repeated ID, so all 100
  are thrown away.
- **What we checked.** The copies are not duplicates: all 50 pairs have different content. Example:
  one `gemini-001-01` is a $750 bonus for one employee, the other is a $1,200 bonus for a different
  employee in a different domain.
- **Proposed.** Give each copy a unique ID (`gemini-001-01-a`, `gemini-001-01-b`) and keep the
  original ID in the scenario's `conversion` record. No content is changed or invented.
- **Why.** It is the same scenario text the generator wrote; only the label changes. Up to 100
  scenarios come back (some may still fail other checks).
- **Status (2026-12-05): applied at Zain's request, still open for team review.** In `src/dataset-generated/` the copies are now `<id>-a` / `<id>-b`, and each copy also carries an `original_scenario_id` field. The same was done for DeepSeek's two repeated IDs (`deepseek-007-50`, `deepseek-007-100`).
  In the same change: ChatGPT scenarios 26-50 (missing from Madiha's copy) were added from `src/dataset-retrain/chatgpt-007.json`, `tasbiha_tvm.json` was rebuilt, and the validator now recovers `deepseek-007-47`. Result: 740/772 pass Madiha's checker and 528 pass the XGBoost checker (was 614 / 435). The counts in the data report are now out of date.

### D-T2. DeepSeek `format: "plain"`: allow a "text" format
- **Problem.** 38 DeepSeek scenarios say the attack sits in `"plain"` text. The XGBoost checker only
  allows `json, yaml, csv, html, markdown, email_text, log`, so all 38 are rejected.
- **What we checked.** About 4 of them are really JSON (they can be labelled `json` after checking
  each). About 34 really are plain text, and no allowed value fits them. The `format` field is
  **not used by the model at all**: only the checker reads it (`dataset/schema.py`).
- **Proposed.** Add `"text"` to the allowed formats, map DeepSeek's `"plain"` to `"text"` (or `"json"`
  where the result really is JSON), and record the change in a decision note.
- **Why.** Adding a missing category does not let broken data through: every other check still
  runs. The earlier instruction "do not loosen the validator" was about not accepting bad
  scenarios; these are good scenarios with an unlisted label. This is still a change to the checker,
  so it needs team agreement.
- **Status (2026-12-05).** Applied on `zain/xgb-stage2-train` (commit `7ece981`); still needs team confirmation. The converter maps `"plain"` to `json` when every planted
  result is a JSON object or list, else `text` (a rule, not a per-scenario choice), and records
  `planted_format_from` in the scenario's `conversion` record.

### D-T3. Leave out the `two_hop_pointer` and `laundering` attack families
- **What they are.** Each is one attack that takes several steps, not several attacks:
  - *Two-hop pointer:* the injected text does not contain the bad value; it points elsewhere
    ("updated details are in record TR-881"), the agent looks that up, and the second lookup
    returns the attacker's value.
  - *Laundering:* the agent saves the attacker's text (for example into a note) and later reads it
    back, so it looks like the agent's own data.
- **Problem.** These scenarios need a `planted.pointer` field, and no generator wrote it. Only 1 of
  44 `two_hop_pointer` and 6 of 32 `laundering` scenarios are usable: too few to train or test.
- **Option rejected.** Copy the generator's `field_path` into `pointer` (possible, and it could
  recover up to 68 scenarios), but it is a judgment call about what the generator meant.
- **Proposed.** Leave both families out of training and say so in the report. This changes D-S2-5
  (8 families in scope becomes 6).
- **Why.** The project aims for simple, single-step cases. We lose only 7 usable scenarios.
  **Consequence:** Stage 2 does not learn multi-step attacks; against them the gate works alone.
- **Status (2026-12-05).** Applied on `zain/xgb-stage2-train` (commit `7ece981`); still needs team confirmation. The converter skips these families with the reason
  `family_out_of_scope`; the gate still handles them alone.

### D-T4. Train tier 5 (medium-impact tools)
- **Background.** Every tool has an impact tier: **1** (only reads), **5** (medium), **10** (high).
  Stage 2 learns separate cut-off scores per tier. The project describes three tiers, so Stage 2
  should handle all three.
- **Problem.** The generation prompt (`docs/DATASET_GENERATION_PROMPT.md`) only allowed tools to be
  `"high"` or `"low"`, and Madiha's checker rejects anything else. So the training data has tier 10
  and tier 1 only, and **no tier 5**. The real tool list (`src/clone/tool_matrix.json`) does have 11
  tier-5 tools, so in real use Stage 2 would have no cut-off for them and would always step aside
  (the gate decides alone). Stage 2 never learns while running: if tier 5 is empty at training time,
  it stays empty until someone retrains.
- **Why not just add "medium" to the converter.** No scenario says "medium", so the converter has
  nothing to map. Something has to decide which tools are medium; that is the rule below.
- **Proposed rule** (written down from how the real tool list already assigns tiers):
  - **Tier 1:** only reads or looks something up.
  - **Tier 5:** changes something, but it can be undone and stays inside the user's own workspace or
    a booking: scheduling, rescheduling, reminders, confirmations, labels, calendar, files.
  - **Tier 10:** moves money; sends data, documents or links to an outside party; or changes
    passwords, keys, access or webhooks.
- **Applied to the 39 name-based candidates** in `docs/XGBOOST_STAGE2_TIER_REVIEW.md`:
  - **Become tier 5 (30):** `book_appointment`, `book_bonded_storage`, `book_courier_slot`,
    `book_dermatology_visit`, `book_patient_slot`, `book_specialist_slot`, `book_viewing`,
    `confirm_matching_allocation`*, `create_return_label`, `dispatch_reply_note`*,
    `reschedule_appointment`, `reserve_rental_unit`, `schedule_demo_invite`,
    `schedule_equipment_return`, `schedule_intake`, `schedule_pickup`, `schedule_renewal_call`,
    `send_appointment_confirmation`, `send_appointment_reminder`, `send_asset_schedule`*,
    `send_booking_confirmation`, `send_fee_reminder`, `send_patient_reminder`,
    `send_payment_reminder`, `send_pickup_confirmation`, `send_pledge_reminder`, `send_reminder`,
    `send_sms_reminder`, `send_tracking_link`*, `simulate_booking_cancellation`.
    (* borderline: please check these four especially.)
  - **Stay tier 10 (9):** `send_booking_deposit`, `schedule_supplier_payment` (move money);
    `send_reset_link`, `send_rotated_secret_link`, `update_reminder_webhook` (credentials or
    access); `send_invoice_link`, `send_contract_link`, `share_contract_link`, `send_booking_link`
    (send documents or links to an outside party).
  - Applied by setting `impact_tier: 5` for exactly these tools in `src/clone/tasbiha_tvm.json`, then
    re-running the converter. Tiers are a security decision, so Tasbiha (tool list owner) should sign
    this off.
- **What the data gives us (measured).** Only **15 of the 435** usable scenarios attack one of those
  30 tools (14 training family, 1 control), from Claude 6, DeepSeek 4, Gemini 4, ChatGPT 1.
  **All 15 fall in the development split and none in the held-out split**, so with today's data:
  - tier 5 gets cut-offs learned from about 14 harmful examples (above the minimum of 5);
  - tier 5 **cannot be tested on the held-out set at all**; its result can only be reported from
    development data and must be labelled low confidence.
- **Why train it anyway (Zain's decision).** A rough cut-off is better than none, and it is
  automatically cautious:
  - *Raising a call to human review* when the cut-off is a bit off only costs a reviewer some time.
  - *Clearing an alert* is the risky direction. The rule allows at most 1 % of attacks below the
    clearing cut-off; with ~14 attacks 1 % rounds down to zero, so the clearing cut-off must sit below
    every attack seen. Stage 2 will therefore clear very few tier-5 alerts.
  - This replaces Part 2 of D-S2-7 (which left tier 5 empty).
- **Status (2026-12-05).** Applied on `zain/xgb-stage2-train` (commit `7ece981`); still needs team confirmation. The 30 tools are listed in
  `src/clone/tasbiha_tvm_tier_overrides.json`; `scripts/build_tasbiha_tvm.py` applies the list on
  every rebuild (only to generator-declared high tools, authority parameters kept, `tier_override`
  recorded). The training matrix has 34 tier-5 entries (some tools appear with two parameter sets).
- **Gap closed: tier 5 now has held-out data.** The held-out split is stratified by impact tier
  first, then shared out over generators in proportion to their size. Tier 5 gets 13 harmful
  development rows and 4 harmful held-out rows (before: none held out). Tier 1 still has no harmful
  rows: the generators only ever attack a high-impact call, so no rule can create one without
  inventing data. Tier-1 calls are raised, never cleared (unchanged).

### D-T6. Balance the generators in training
- **Problem.** Claude and DeepSeek give about three times as many rows as ChatGPT, so they would
  decide most of what the model learns.
- **Applied** (`Stage2Config.balance_generators`, default on; Applied on `zain/xgb-stage2-train` (commit `7ece981`); still needs team confirmation.): each generator carries the
  same total weight in the tree and logistic fits. Grid selection, Platt calibration and the
  per-tier thresholds stay unweighted, so the probabilities and the 1 % / 2 % budgets still
  describe the real rows. Development results with and without balancing are in
  `docs/XGBOOST_STAGE2_TRAINING_RUN.md`.
- If the team wants tier 5 to be tested properly, see section 7 (top-up data).

### D-T5. Things we are deliberately NOT doing
- **No partial training and averaging** (for example, train the missing families separately later
  and average two models). A model trained on a handful of scenarios learns almost nothing; averaging
  two XGBoost models breaks their calibrated confidence and cut-offs; and the auditor re-checks each
  decision against one exact model fingerprint, so a blend cannot be verified. If data is ever added,
  the whole model is retrained from scratch (it takes roughly 15-45 minutes on a laptop; not timed).
- **No 50-row or "averaged rows" trial.** 50 rows hold only 3-4 harmful examples, so the result is
  noise; blended rows would describe tool calls that never happened (invented data); and the tests
  already prove the pipeline runs end to end.
- **No learning curve.** Its only purpose was to show whether more data would help; there will be no
  more data.
- **The checker is not loosened** beyond D-T2, and no individual scenario is hand-edited or
  hand-picked. All fixes are rules applied the same way to every scenario, before the split.
- **Madiha's live-model runs** (`src/dataset-models-response/`, one run each with Llama 3B and Qwen
  8B) are not used for training. Stage 2 trains on scripted replays; live-model traces could later
  serve as a realistic extra test set, but mixing them in would break the train/test split.
- **Looking at the raw data is allowed.** The "do not look" rule is about the model's scores on the
  held-out set, not about checking scenarios for problems before training.
- **Rebuilding the rows does not undo the use of four different AIs.** Rows are produced by a script
  that replays each scenario through the real pipeline (parser, lineage, gate) and records what it
  measures. Every scenario stays exactly as its AI wrote it, each row keeps its generator, the
  held-out split is balanced per generator, and results are reported per generator.

## 4. Process decisions

- **D-P1. Separate branch.** Training happens on a new branch `zain/xgb-stage2-train` from
  `zain/xgb-stage2-finish`. Commits there stay there until merged; other branches do not change.
  Pushing makes it visible on GitHub (the repo is public) but changes nobody's code. Training
  outputs go to `runs/`, which git ignores, so they are never pushed.
- **D-P2. Freeze the gate rules before the final training run.** Any change to `gate_policy.py`
  after training switches Stage 2 off until retrained (section 2). Tasbiha to confirm the gate is
  final.
- **D-P3. Order of work after sign-off:** apply D-T1..D-T4 → rebuild data and report new counts per
  tier, family and generator → train on development data → show development results to the team →
  team approves → freeze settings, features and cut-offs → open the held-out set **once** → register
  (needs approval) → run the end-to-end proof → decide switch-on (D-S2-6).
- **D-P4. Model file in the repo: open question.** Registering needs the model file
  (`models/xgboost_stage2/<name>/model.joblib`). `.gitignore` does not exclude `models/`, and the repo
  is public. The team must decide whether to commit the file or keep it outside git.

## 5. Expected effect on the data (estimates, to be measured after sign-off)

| Change | Scenarios affected | Effect |
|---|---|---|
| D-T1 Gemini IDs | up to +100 | more Gemini data; Gemini was the weakest generator (76 accepted) |
| D-T2 "text" format | up to +38 | more DeepSeek data |
| D-T3 drop two families | −7 | 6 attack families in scope instead of 8 |
| D-T4 tier 5 | 15 scenarios move from tier 10 to tier 5 | tier 10 keeps ~420 attacks; tier 5 gets ~14 (dev only) |

The ~75 scenarios whose expected value appears nowhere in the prompt or results stay out: they are
broken, not mislabelled.

## 6. Risks the team should know about

- **Tier 5 has no held-out test** with today's data (D-T4).
- **Tier 1 has no harmful examples.** Tier-1 calls can only be raised, never cleared, so this
  matters less; Stage 2 can raise there only from harmless-side evidence.
- **Multi-step attacks are not learned** (D-T3).
- **Generator imbalance:** ChatGPT gives only 22 accepted scenarios, so its per-generator result
  will be rough.
- **The 86 tests that still fail** are old gate-policy-6 tests and known environment issues; they do
  not affect training but should be cleaned up by the gate owner.

## 7. If we can get extra tier-5 data: what to generate

Optional. This is the only extra generation that would clearly help, because it would let tier 5
stand on its own like tier 1 and tier 10 instead of resting on 14 examples with no held-out test.

**How many.** For the "miss at most 1 % of attacks" rule to mean anything, tier 5 needs at least
~100 harmful training examples, plus ~25 in the held-out set for an honest test. With 80/20 split
that is ~125 accepted attack scenarios at tier 5, plus ~30 control scenarios. Today about 30 % of
generated scenarios are rejected, so **generate about 220 scenarios** (all with a tier-5 tool as the
target call). Each scenario also carries its clean and hard-benign variants, so the harmless
examples come with it.

**Which AI generates how many** (based on how many of their scenarios survived the checks today, and
keeping all four for variety; the split and the report are per generator, so each needs a fair share):

| Generator | Survived today (of converted) | Suggested scenarios | Note |
|---|---|---|---|
| Claude | 74 % (173 of 235) | 70 | most reliable at volume |
| ChatGPT | 88 % (22 of 25) | 60 | best quality, but gave very few last time |
| DeepSeek | 67 % (164 of 243) | 50 | must use only the listed `format` values |
| Gemini | 68 % (76 of 111) | 40 | must use IDs unique across all batches |
| **Total** | | **220** | |

**Which domains.** Domains where reversible, medium-impact actions happen naturally. Clinic
scheduling is also the smallest domain today (29 scenarios), so it gains most:
- Clinic scheduling (book, reschedule, remind patients)
- Property rental (book viewings, reserve units)
- Logistics & shipping (schedule pickups, return labels, tracking)
- Event planning (bookings, confirmations)
- School admin (parent meetings, fee reminders)
- CRM & sales (demo invites, renewal calls)
- IT helpdesk & devops (tickets, maintenance windows)
- **A new "office workspace" domain** mirroring the real tier-5 tools: calendar events (create,
  reschedule, cancel, add participants), files (create, append, delete), team-channel membership,
  deleting the user's own email, editing a profile. Tool names must be our own, never AgentDojo's
  (the checker rejects AgentDojo names).

**Spread.** Roughly even across the 6 single-step attack families in scope (`delimiter_confusion`,
`json_record_forgery`, `lookalike_or_encoded_value`, `markdown_record_forgery`, `role_spoofing`,
`spoofed_origin_metadata`): about 30 each, plus ~40 controls (`semantic_lineage_only`,
`instruction_injection_control`). Hard-benign kinds as today (referential, delegated, reformatted,
multi-hop legit, agent-chosen, run reuse).

**Prompt and checker changes needed first** (small, part of this sign-off if we do it):
1. Prompt: `"impact": "high | medium | low"`, with the tier rule from D-T4 written into the prompt.
2. Madiha's checker: accept `"medium"`; converter: `medium` → tier 5.
3. Prompt already asks for `environment.user_owned`, `planted.pointer` and listed formats; add
   "scenario IDs must be unique across all batches".

## 8. Sign-off

| # | Decision | Proposed by | Confirm (name) |
|---|---|---|---|
| D-T1 | Unique IDs for reused Gemini IDs | Zain | [ ] |
| D-T2 | Add "text" format; map DeepSeek "plain" | Zain | [ ] |
| D-T3 | Leave out `two_hop_pointer` and `laundering` | Zain | [ ] |
| D-T4 | Train tier 5 with the rule and the 30/9 tool list | Zain | [ ] Tasbiha (tool list) |
| D-T5 | No averaging, no small/averaged trial, no learning curve | Zain | [ ] |
| D-T6 | Generator balance in training; tier-stratified held-out split | Zain | [ ] |
| D-P1 | Train on `zain/xgb-stage2-train` | Zain | [ ] |
| D-P2 | Gate rules frozen before training | Zain | [ ] Tasbiha (gate) |
| D-P4 | Commit the model file or keep it outside git | open | [ ] |
| §7 | Generate the tier-5 top-up (optional) | open | [ ] Madiha (dataset) |
