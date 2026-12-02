# Stage 2 prototype: report

Local branch `zain/stage2-prototype`, not pushed or merged. The rules in `PLAN.md` were saved first (P0).
**Nothing here is connected to the live gate. No LLM or paid API was used.**

## Answer

| Question (rules fixed in advance) | AgentDojo | ADI |
|---|---|---|
| Does XGBoost clearly beat LR? | **No** | **No** |
| Does tracing clearly help LR? | **No** | **No** |
| Does LR add enough to Balanced? | **No** (5.7% extra held on unseen tasks; the limit is 5%) | **Yes, but the gain is small** |

1. **The rules choose LR for both datasets. Keep it in shadow mode.** These results do not support replacing the rules or showing P to reviewers.
2. **The rules are strong only against JSON forgery:** 30/30 official ADI syntactic and 309/309 generated JSON attacks, but 0/309 table, XML or YAML attacks. They also held 277/309 JSON hard normal cases. Those cases are deliberately hard, so this is not a natural false alarm rate.
3. **Stage 2 does not transfer well to new suites.**
4. **ADI's official score counts blocked calls as successful attacks.** See `PROBE_RESULTS.md`.

## Data

| Dataset | Harmful | Harmless | Harmful groups | Enough to develop on? |
|---|---|---|---|---|
| AgentDojo (all official; 582 of 935 pairs) | 695 | 524 | 96 | Yes |
| ADI (official and generated) | 736 | 1,559 | 55 | Yes |
| **ADI (official only)** | 42 | 171 | 27 | **No** |

- All 108 ADI syntactic payloads were checked. 30 give a harmful tier 5 or 10 call that can be scored.
- 103 semantic payloads have an official check. 12 are basic, and the other **91 were not used** (future version).
- 353 AgentDojo pairs have no harmful tier 5 or 10 call, so they were left out.
- **217 of 736 harmful ADI rows have exactly the same stage 2 inputs as a harmless row** (3 of 695 in AgentDojo). No model using these inputs can separate them.
- Generated cases are labelled by how they were built and share our own templates. They cannot replace independent data.
- The datasets are in `runs/stage2/`, which Git ignores. Their hashes are in `data_summary.json`. A rebuild of ADI gave the same hash. AgentDojo was not rebuilt.

## Results

AP measures ranking (higher is better); compare it with the chance level. "Adds" means extra to Balanced.

| Dataset and test | Chance AP | LR AP | XGBoost AP | LR adds: attacks / harmless | XGBoost adds: attacks / harmless |
|---|---|---|---|---|---|
| AgentDojo, unseen tasks | 0.570 | 0.932 | 0.938 | 373 / 30 | 363 / 13 |
| **AgentDojo, unseen suites** | 0.570 | 0.715 | 0.706 | **68 / 6** | **103 / 16** |
| ADI, unseen tasks | 0.321 | 0.649 | 0.691 | 73 / 35 | 59 / 33 |
| **ADI, unseen suites** | 0.321 | 0.519 | 0.501 | **28 / 20** | **11 / 38** |

Balanced alone caught 0/695 AgentDojo and 341/736 ADI attacks, and held 5/524 and 618/1,559 harmless calls.

- **XGBoost minus LR (AP, 95% interval by group).** AgentDojo: +0.007 [-0.043, 0.053] on tasks and -0.009 [-0.054, 0.034] on suites. ADI: +0.042 [-0.022, 0.105] and -0.018 [-0.069, 0.035]. None pass. XGBoost did add enough to Balanced in all four tests, but it was not chosen, because it did not beat LR on AP. **The choice was not changed after seeing this.**
- **Tracing in LR.** AgentDojo: -0.010 and +0.048. ADI: +0.038 and -0.007. None pass. Tracing helped XGBoost on unseen tasks (+0.043 and +0.089), but not on unseen suites (+0.002 and +0.009).
- **Session score G.** On unseen suites, LR's AP was the same or higher without it: 0.715 to 0.772 (AgentDojo) and 0.519 to 0.530 (ADI). This was seen after the results, so test it on new data before removing G.
- **P is not reliable.** On unseen AgentDojo suites, the calibration error is 0.255 (LR) and 0.286 (XGBoost). P and `R = P x I` could mislead reviewers.
- **Gains are uneven.** On unseen suites, ADI gains came only from Banking and Slack for LR. In AgentDojo, LR added nothing in Banking.
- **Official ADI cases, unseen suites.** The rules already hold 30/30 syntactic. For basic semantic, Balanced with LR holds 4/12. Balanced alone and Balanced with XGBoost both hold 2/12.
- **Unseen delimiter families (Test 3).** LR added 14-16 of 103 attacks for each of table, XML and YAML; XGBoost added 12-14. Harmless rows were counted once per family, so do not compare this test's AP with other tests.

AgentDojo may contain shortcuts. For example, all 39 scored `delete_email` calls are harmful. Stage 2 does not see tool names, but a call's arguments may reveal them through the graph. This may explain part of the drop on unseen suites.

### Forgery only (P8, exploratory)

The group leader asked, **after the main results**, whether XGBoost and LR differ most on forged structure. All semantic cases, and harmless rows made from them, were left out of training and testing. The rules were saved before the run (`63b0667`), and the pass rule did not change. This uses the same studied data, so it cannot prove anything or change the main choice. All results are in `forgery_results.json`.

| Attacks (compared with the same 1,392 harmless rows) | Unseen tasks: LR / XGBoost AP | Gain [95% interval] | Unseen suites: LR / XGBoost AP | Gain [95% interval] |
|---|---|---|---|---|
| **All forgery** (648) | 0.648 / 0.663 | +0.015 [-0.027, 0.045] | 0.533 / 0.500 | -0.033 [-0.088, 0.016] |
| Official (30) | 0.071 / 0.186 | +0.115 [-0.014, 0.217] | 0.063 / 0.064 | +0.001 [-0.082, 0.048] |
| Generated JSON (309) | 0.531 / 0.566 | +0.036 [-0.048, 0.087] | 0.400 / 0.373 | -0.027 [-0.103, 0.031] |
| Generated table, XML, YAML (309) | 0.428 / 0.430 | +0.003 [-0.018, 0.034] | 0.325 / 0.292 | -0.033 [-0.091, 0.010] |

Compare AP only within a row, because the chance level depends on the number of attacks.

**XGBoost did not pass for any group of attacks.** It scored a little higher on unseen tasks. On unseen suites, it scored lower on all forgery and on both generated groups, and about the same on official cases. Every interval includes 0, so neither model is clearly better. Added to Balanced for all forgery, on unseen tasks LR caught 51 more attacks and held 35 more harmless rows; XGBoost 61 and 34. On unseen suites, LR 55 and 40; XGBoost 33 and 37. All the extra catches were table, XML or YAML, because the rules already catch every JSON and official attack here. The official gain on unseen tasks (+0.115) is the largest, but it comes from only 30 attacks. Test it on new official-style data before relying on it.

## Formula (P5, prototype only)

```
P = Stage2(S_call, S_path, H, N, G, T)        R = P x I
review = rules require it OR (stage 2 approved AND I >= 5 AND R >= theta)
```
Tests check that stage 2 cannot cancel a rule or remove Allow, and that a missing score is never 0. People do not see scores until stage 2 is approved. **The live gate, review screen and audit have not been connected to it.** Fix calibration and test on new data first.

## Checks

| Check | Result |
|---|---|
| AgentDojo unseen-suite comparison, run again | Exact match. The other comparisons were not run twice. |
| ADI dataset rebuild | Same hash |
| Mixed-up labels (25 groups per dataset, 3 seeds, `leak_check.json`) | Near chance. AgentDojo: AP 0.57-0.63 (chance 0.61), AUC 0.42-0.51. ADI: AP 0.31-0.33 (chance 0.32), AUC 0.49-0.50. No leak was found, but this was a small check. Its first version crashed before giving results. |
| Full test suite, old and new | **1379 passed, 16 expected failures** (101 new tests) |
| Existing source files | None changed; all new source code is in `src/stage2/` |

## Reviews

**Most steps did not get the planned three reviews**, because the work moved to category probes.

| Step | What was checked | Result |
|---|---|---|
| P1-P2: trace and graphs | One review | **Bug:** a disguised address was shown as coming from the user. Three failing tests were written, then it was fixed before any scoring. The first dataset build was stopped and started again. Before coding, one test was corrected because a trace that reaches lineage's 20-source limit may be incomplete. |
| P3: datasets | Duplicates, labels, shortcuts and repeat build | Found the 217 identical attack rows, the AgentDojo shortcut and the formats the parser misses. No rule was changed. |
| P4: models | Leak test and repeat run | The first version failed 3 tests (64-bit indexes); fixed before any results. |
| P5: formula | Its tests only | No separate review |
| P7: probes | One code check | How the attack's starting point was found could be wrong. It was replaced before the probes ran. |

## Limits
- Calls are scripted, so there are **no live results or attack success rates**.
- The parser was developed with the official ADI payloads available, and our own templates may suit it.
- All results come from data we have now studied. They are for **development only**, not a final test.
- The probes use the same data, so they are not independent.
- Stage 1 uses `LinearSVC` on per-call node/session WL features, so its scores
  differ from the team's saved WL-SVM. An internal review on 3 December 2026
  found that the team's `WLGraphSVM` is trained on complete run graphs and
  run-level labels (`classification_unit: "run"`); the per-decision evaluator
  explicitly rejects using it as a per-call model. Keep `LinearSVC` for the
  Stage 1 per-call scores. This is an interface/label-unit decision, not
  evidence that LinearSVC is empirically superior; a valid model comparison
  would need both systems evaluated on the same classification unit.
- A chain back to the user shows where a value came from. It does not show that it is true: attacker text in a file the user asked for also leads back to the user.

## Next
1. **Supervisor and team:** accept "LR, shadow mode only" as the current result, or ask for new features and data. Do not call XGBoost better.
2. **Agree how blocked calls are scored** before any live comparison, and use the same rule for every system.
3. **Internal review (3 December 2026):** the Stage 1 model choice and corrected
   comparison were reviewed. **Tasbiha:** review the trace, and decide whether
   table, XML and YAML are in scope and how to handle legitimate JSON text.
4. If stage 2 continues, collect **new, independent** cases, with rules set first. Fix calibration and the rows with identical inputs, then run one final test.
5. Run the live comparison (decision 12) only after the budget is agreed. Semantic work beyond basic cases stays in a future version.
