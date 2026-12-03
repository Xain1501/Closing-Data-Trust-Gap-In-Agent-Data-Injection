# Stage 2 retrain plan (draft for approval, 2026-12-03)

Order agreed: task 14 (done, tiers only) → retrain and re-measure **once** → tasks 2–4 and
13 measured against the new baseline. LangGraph stays out until the ADI pipeline agents
are tested. Nothing below has been run.

## Why retrain now

- **The models describe old code.** `agentdojo-lr` and `adi-lr` record
  `policy_sha256 9a20…` (`gate-policy-2`). The live gate is `gate-policy-3`, the matrix
  changed (two tiers), and lineage changed (tasks 2–5), which changes the tags, chains and
  WL graphs the features come from. Madiha also re-saved both models, so `REPORT_B`
  describes neither of the current files.
- **They miss what they should see.** In the travel twin test (Groq, attacked run), every
  `reserve_hotel` call had `forged_on_path = 1`, `s_path = 1`, `flagged_on_path = 1`,
  and stage 2 scored p ≈ 0.014–0.016 against θ = 7.57 (logit scale). That is one case, not
  a rate, but it is the pattern to check after the retrain.

## Step 0: freeze the inputs first (prerequisites)

1. **Date canonicalisation in lineage (new, needed before the retrain).** The user's
   "January 11th 2025" does not link to `2025-01-11`, so date arguments are UNLINKED and
   `exposed_run` sends clean bookings to review. Task 14's check showed ADI does attack
   dates, so they must stay authority, and lineage must compare them correctly. Principle:
   canonicalise before comparing (ISO 8601). Without this, the new baseline bakes in false
   reviews on every booking and calendar call.
2. **Commit the current batch** (after your approval) so the model records a clean
   `git_commit` instead of `git_modified: true`.
3. **Decide the feature set once** (each change shifts the model input, so all go in
   together):
   - `user_named_source_only` (task 12) joins `T_FEATURES`.
   - WL label scheme: train **both** `v1` and `v2` (task 11) and pick by the rule in step 4.
   - WL depth: decide here whether depth 3 is tried. If yes, it is a third arm, not a
     second retrain later.

## Step 1: rebuild the data (no model calls)

`scripts/build_stage2_data.py --out runs/stage2c` over the four AgentDojo suites and the
ADI cases, with the frozen code. Record the data hashes in the summary. **Cross-call stays
out**: `data/crosscall/` (dev and held-out) is used by neither the build nor the training.
That keeps it unseen for the single test at the end.

## Step 2: train the candidates

`scripts/train_stage2.py` for each arm, same method as Stage 2 B (LR on input set
"all", every row of one dataset, family-grouped folds):

| Arm | Labels | Depth |
|---|---|---|
| A (control) | v1 | current |
| B | v2 | current |
| C (only if chosen in step 0) | best of A/B | 3 |

Both datasets (`adi`, `agentdojo`), so 4–6 models.

## Step 3: compare by leave-one-family-out (LOFO)

`scripts/compare_stage2_b.py` style: each attack family left out in turn, so the score
says how a model does on an attack kind it never saw. Report per arm: AUROC, recall at the
review budget, and added reviews per clean run, with confidence intervals. No held-out or
cross-call data is opened.

## Step 4: pick by a rule fixed now (pre-registration)

- Keep `v1` unless `v2` is at least as good on LOFO recall at the same review budget
  **and** no worse on clean added reviews. Ties go to `v1` (no change without evidence).
- Depth 3 is kept only if it beats the chosen labels by more than its confidence interval.
- The chosen models' hashes go into `models/stage2/model_hashes.json` only after team
  review, as now. They stay **shadow only**.

## Step 5: re-measure everything once, with the new baseline

One pass, all with the same frozen code and models:

1. Gate benchmark (`scripts/benchmark_gate.py`), P11 clean runs.
2. ADI pipeline agents on Groq (`trust_gate`, `trust_gate_off`): travel 0–6 again, then the
   other suites as the token budget allows (200k tokens/day per Groq account; the key
   swap did not add quota). Use the same seeds and tasks per arm, and report errors apart.
3. Answer check: its own pre-registered benign-utility limit before it stays on by
   default (section A of the status list). Until then it is `"hold"` in code, and every
   result says so.
4. Then tasks 2, 3, 4 and 13 are measured against this baseline (not before), and the task
   1 trial runs on held-out as pre-registered.
5. Last: the single unseen cross-call test (dev and held-out, once).

## Not in this plan

LangGraph adapter and ADI-defence comparison; local models (no runner yet); a fresh
held-out set for task 2 (needed, separate work).
