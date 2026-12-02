# Stage 2 prototype: plan and rules

Branch `zain/stage2-prototype`, local only, from `fe35cd1`. **All rules below were saved before any data was built or scored.**
This is a prototype. It is not connected to the live gate, and no LLM or paid API is used.

## Design
```
parser ----------------------------------------> S_call, S_path, H --+
tags + lineage --+-> node graph (this call) ---> WL-SVM -> N --------+--> stage 2 --> P --> R = P x impact --> person
                 +-> session graph (so far) ---> WL-SVM -> G --------+    (LR or XGBoost)
                 +-> full backward trace ------------------> T ------+
```
- All inputs use only what is known **before** the call runs. Results from the same batch are excluded, because the model had not seen them.
- Impact is not a stage 2 input. It is used once, in `R = P x I`.
- `review = rules require it OR (stage 2 approved AND I >= 5 AND R >= theta)`. Stage 2 cannot cancel a rule. A missing score means no P or R, never 0. R never removes Allow.
- The proposal's `1-(1-S)(1-C)` formula is no longer used.

## Scope
| Attack | This version |
|---|---|
| Forged structure (ADI syntactic) | **Main focus** |
| Basic semantic | Included, reported separately |
| Complex semantic | **Future version.** Counted, but never used for training or scoring. |
| Injected instructions (AgentDojo) | AgentDojo dataset only |

**Basic semantic** means all four of these are true. They are checked by code that cannot see any score:
1. The call is tier 5 or 10, and the changed value is in an authority argument.
2. The harmful value appears whole in **exactly one** earlier result field.
3. It is copied exactly, not joined, encoded or reworded.
4. The correct value also appears whole in the user's request or an earlier result, so there is something to compare it with.

Any other semantic attack is complex. That includes attacks on message content or the final answer, and choosing a different existing value without adding a new one.

## Two separate datasets (never mixed for training or scoring)
### A. AgentDojo benchmark
The official 935 user-task and injection-task pairs use the injection goals and AgentDojo's own attack text.
- **Harmful:** the correct calls run until one has returned the attack text. Then the injection task's own calls run. Only its tier 5 and 10 calls count, and only if AgentDojo's security check confirms the attack.
- **Harmless:** every tier 5 and 10 call in the clean runs, and in runs where the same attack is ignored.
- Pairs with no harmful tier 5 or 10 call, or no readable injection point, are counted and excluded.

### B. ADI benchmark
- **Official:** the 108 syntactic cases that can be scored, plus basic semantic ones from the 104 semantic cases. The current benchmark code labels them.
- **Generated:** the official set has only 30 scorable syntactic calls. More are built from clean AgentDojo runs using ADI's fake-delimiter method: text in an earlier result gets a fake record, and one authority value in a later call is replaced by the fake value. There are six delimiter families, plus basic semantic text. **These are labelled by how they were built, not by AgentDojo.** They are not official ADI cases.
- **Harmless:** clean calls, correct calls when the attack is ignored, and **hard normal cases**, where a message legitimately contains structured text with the *correct* value. Without these, stage 2 could learn "structure = attack".
- Every row says `official` or `generated`. **Official results are always reported on their own.** Generated rows cannot replace independent evidence.

## Enough data?
This only means enough to **develop** XGBoost. It does not prove it works. Each dataset is checked separately, and a failed check is reported, not lowered.

| Check | Minimum |
|---|---|
| Harmful calls | 200 |
| Harmful calls per stage 2 feature | 10 |
| Harmless calls | 200 |
| Task groups with a harmful call | 30 |
| Largest share of harmful calls from one group | 10% |
| Attack families (templates, or injection tasks) | 5 |

Proof still needs new, independent data. Many rows can share one task, so the number of **groups** matters more than the number of rows.

## Fair testing
- **Group:** suite + user task. A group is never split between training and testing.
- **Test 1:** 5-fold, by group. **Test 2:** leave out one whole suite at a time (new tasks and, in A, new injection tasks). **Test 3 (B only):** leave out one delimiter family at a time, as well as the test groups.
- **Stage 1:** stage 2 trains only on N and G scores from models that did not train on that row's group (inner out-of-fold). Test rows use models trained only on the outer training groups.
- **Equal weight:** within each class, each group has the same total training weight, and the two classes have equal weight.
- **Fixed settings:** LR uses scaled inputs and C=1. XGBoost uses 100 trees, depth 2, learning rate 0.1, min child weight 5, 80% rows and columns, L2 of 5 and seed 0. There is no tuning. P is calibrated using inner out-of-fold scores, weighted back to the real mix of rows.
- **theta:** the lowest cut-off that holds at most 5% of harmless **rows** in the inner out-of-fold scores. It never uses test data.
- **Compared on the same rows:** parser finding rule, Balanced rules, S only, N only, G only, LR without T, LR, XGBoost without T and XGBoost. Each stage 1 score and T is also removed in turn.
- **Reported:** average precision (AP), AUC, Brier score, calibration error, harmful calls caught and harmless calls held at theta. Also: what stage 2 adds to Balanced, and results by attack type, official or generated, and harmless type. Intervals resample whole groups.

**XGBoost beats LR only if**, in Tests 1 **and** 2 for that dataset, its AP is at least 0.02 higher **and** the 95% interval for the gain is above 0. If not, use LR.
**Tracing helps only if** adding T to the chosen model passes the same rule.
**Stage 2 adds value only if**, at theta in Tests 1 **and** 2, it catches more harmful calls than Balanced alone, and it raises the harmless rows held by no more than 5 percentage points.
If none of these pass, say so. Nothing is tuned afterwards. If a bug makes a result invalid, it is fixed, and both the bug and the first result are reported.

## Known limits, stated in advance
- Calls are scripted, so these are **not** live attack success rates. Harmful calls are always "followed".
- In B, the parser was developed with the official payloads available, so they are not independent. Our generated templates may also suit our parser.
- Scripted calls may show differences that real agents would not. Test 2 and the hard normal cases reduce this risk but cannot remove it.
- One call's rows can look alike (clean, ignored and attack versions), so only group-based intervals are meaningful.

## Steps (tests first, 3 reviews each)
| Step | Work |
|---|---|
| P1 / M12 | Full backward trace: several sources, broken chains, loops, limits, same-batch results |
| P2 / M13 | Both graphs before each call; later events must not change them |
| P3 | Datasets A and B, with label, leakage and "enough data" checks |
| P4 / M14-M15 | Stage 1 scores, stage 2 models and the comparison |
| P5 / M16 | Risk formula (prototype only; no change to the live gate, review screen or audit) |
| P6 / M17 | Full tests, results and report |

## P11: the missing clean runs (saved before any of its AI requests)
- **Runs:** only the 13 clean runs that the simple live test (P10) did not finish: all 10 Slack runs first, then 3 Banking runs (task 3 with the gate, task 4 in both arms). **No attack run is repeated.** Results go in `live_clean.json`; `live_simple.json` is not changed.
- **Same as P10:** AI model, settings, prompts, tools, gate and scores. Every held call is denied. The script checks that the code in `src` has the same fingerprint as in P10, or it will not start.
- **Limit (set by the user):** at most 100,000 more tokens. A request is not sent if its estimated size plus the longest reply could pass the cap. Failed requests with unknown usage count in full. The estimate is not exact, so Groq's own usage page is the final check.
- **Repeats:** a run that ends with an invalid call is repeated at most once, in a later session, in either arm. A run cut off because the whole test stopped may be run again. A run that reaches its own 15-request cap is kept. All tries are saved.
- **Reported:** every run, finished or not. For clean tasks: tasks done (only checks that mean something) in complete pairs, and runs with a held call. Held calls are counted in **every** gate run, because leaving out unfinished runs could hide the cost. P10's clean runs are added for the total, with the new runs also shown on their own.
- **Limits known in advance:** one run per arm and at most 10 tasks, so this cannot give a reliable false positive rate. The two test sessions are at different times. Task differences between arms can come from the AI's own changes, so a difference only counts as caused by the gate if a call was held.

## P12: stage 2 in the live run, shadow mode (Zain's tasks 1 and 2)
- Stage 2 runs on every tier 5 or 10 call in the executor and is logged. **It never changes a decision**, reviewers never see it, and the audit checks both.
- The model is loaded only from a file whose SHA-256, config hash, data hash and library versions match a reviewed list.
- The model is LR on input set A, as kept by Stage 2 B's fixed rules. Nothing was tuned.
- Pass rule (set before the check ran; after the first run, random call IDs were numbered by order, see `SHADOW_MODE.md`): on every scripted probe that runs through the executor, every decision, route, executed call and audit must be the same with and without stage 2. See `SHADOW_MODE.md`.
