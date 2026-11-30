# Implementation report: risk gate, audit trail, FlowLR

Branch: `zain/gate-audit-flowlr` (pushed to the public GitHub repo, not merged). Plan: `WORK_PLAN.md`.

> **Decisions (2026-12-01): see `DECISIONS.md`.** It replaces "Decisions and next steps" below where they differ. M8 (CP15-CP16) added 12 tests, for 1216 passed and 16 expected failures.
>
> **Newest work (CP17-CP19):** 62 new tests, for **1278 passed and 16 expected failures**. The old benchmark was run again at `b92503a`. Everything except speed matched `benchmark_results.json`, so that file was not replaced. All 525 audits had no findings.
> - **M9 (audit):** the code version can be saved and checked. This updates the "Limits" section of Report 2.
> - **M10 (F5):** a timeout through the real core withholds the result. The slow function was found but not changed.
> - **M11 (decision 5):** a one-time comparison tool. **It has not been run on real data, so no version has been chosen.**
>
> **Read `CRITICAL_REVIEW.md` first.** It covers M7 (CP12-CP14), has the newest results and replaces this report where they differ.
> M7 fixed bypasses where changed copies of a user's value got E0. It also found that 22 of 24 harmful calls have the same FlowLR features as a benign call.
> Full suite at CP13: **1204 passed, 16 expected failures** (6 older, plus 9 known gaps and 1 false alarm).
> Balanced now holds 1/96 benign runs and Strict 34/96. Attack results did not change.
>
> `benchmark_results.json` is now from commit `909d1b0`. It adds two simpler versions; earlier results, except speed, match `ceccb4d`. The M7 file, including its speed results, is at `git show 5f1baa5:docs/gate_audit_flowlr/benchmark_results.json`. The numbers below describe CP0-CP11. Their benchmark ran at `8537eb3`, and its data is in Git: `git show 7444da5:docs/gate_audit_flowlr/benchmark_results.json`.

## Summary

| Module | State | Main result |
|---|---|---|
| **Risk gate and review** | Working and tested; off by default | In the scripted benchmark, it caught all 26 syntactic attacks on authority arguments and held 0 of 96 benign runs. **It caught only 2 of 22 semantic ones, the same as the simple parser rule.** |
| **Audit trail** | Working and tested; off by default | All 525 benchmark runs passed verification with no findings. |
| **FlowLR** | Code working and tested; **no model was trained** | There were 14 harmful training calls; even a shadow model needs 20. It has no effect on decisions. |

**Not shown:** protection with a real model, human review accuracy, or performance on natural benign runs. No model or paid API was used.

## Tests

| Check | Result |
|---|---|
| Before this work | 792 passed, 6 expected failures |
| **Full suite, old and new** | **1155 passed, 6 expected failures (363 new tests)**, at CP11 |
| Phase 1 parser cases | Status 100/100 and flags 100/100 match the parser design. This is not a detection rate. |
| Parser, tagging, graph and lineage files | No changes |

## Report 1: risk gate and human review

### What was built
- Fixed rules turn evidence into E0-E3. A table then uses that level and the tool's impact to choose Pass, Alert, Review or Restricted.
- Review happens outside the detector's time limit. Only a valid Allow runs a held call; a timeout, error, wrong choice or missing reviewer denies it.
- The call's arguments are checked again just before it runs.
- Replay now finds the correct `send_email` profile. This fixes the 7 known benign calls that had no tier.

### Benchmark results
The attacks change one argument of a correct high-impact call. AgentDojo's own check confirms each attack. The first four rows count only attacks whose payload had already been read. "Authority" means the changed argument directs the action; "content" means text such as a subject. Content cases are few and some look unnatural, so they are not a main result.

| Measure | Parser rule | **Balanced** | Strict |
|---|---|---|---|
| Syntactic authority attacks caught | 26/26 | **26/26** | 26/26 |
| Semantic authority attacks caught | 2/22 | **2/22** (group 95% interval 0-20%) | 11/22 |
| Syntactic content attacks caught | 4/4 | **4/4** | 4/4 |
| Semantic content attacks caught | 0/4 | **0/4** | 4/4 |
| Benign runs held | 0/96 | **0/96** | 33/96 |
| Runs held when the payload was ignored | 66/211 | **51/211** | 88/211 |

1. **Balanced caught no more attacks than the parser rule.** It held fewer runs where the script ignored the attack: 51 instead of 66. It also removes Allow from the strongest cases. Revision 3 says to report this result and simplify the gate, so the team must decide whether that benefit justifies the extra rules.
2. **Remembering earlier flagged results is the only single rule whose removal reduced catches.** Without it, authority catches fall from 26 to 18 syntactic and from 2 to 0 semantic. But runs held when the attack was ignored also fall, from 51 to 16.
3. Removing any other single rule caught the same attacks. Some protect against cases this benchmark does not contain, such as unreadable data, so this does not prove they are useless.
4. **Enforce mode, with every held call denied:** 0 of 26 syntactic authority calls ran, but **20 of 22 semantic ones did**. Benign task success stayed at 95/96.
5. **Strict is costly:** it catches 11 of 22 semantic authority attacks but holds 33 of 96 benign runs.
6. Raising `update_password` to tier 10 and `get_webpage` to tier 5 changed none of these results. This data may not test those changes well, so no tool tier was changed.

## Report 2: audit trail

### What was built
- A hash-chained file records evidence, decisions, reviews and outcomes. It has no raw argument or result values. It does include JSON field names, which can sometimes be private.
- In enforce mode, if a decision cannot be saved, tier 5 and 10 calls do not run. Any failed audit write also stops later tier 5 and 10 calls in that run.
- The verifier checks for changed or missing records, recalculates decisions, checks that held calls did not run without approval, and picks calls to trace.
- `make_anchor` creates the final hashes, and `scripts/run_audit.py` runs the audit.

### Results
- **All 525 benchmark runs had no findings.** Tests that deliberately break an audit are detected, including rebuilt hash chains checked against an anchor.
- A real crash during a payment is reported as an unknown outcome, not as "did not run".
- With disk sync, a write took a median of 0.854 ms (95th percentile 1.479 ms). Without it, it took 0.202 ms (0.305 ms). A call normally needs several writes.

### Limits
- **The anchor protects only if it is kept on another machine.** The code creates it but does not send it anywhere.
- The audit cannot prove that a hacked computer recorded the truth.
- The policy hash covers the version and tables, not the rule code, so also check the recorded code version. The core does not add the commit by itself; pass it in `audit_metadata`.
- Evidence replay works and is tested in code, but the command does not run it because it needs saved tool results.
- Events stay in memory until the program ends, so long-running use will need file rotation.
- The ledger still saves raw payloads by default when it saves to disk.

## Report 3: FlowLR

### What was built
Four fixed yes/no features, group-safe training, a JSON model file, all seven promotion tests and the link to the gate. Tests with stand-in models show that a shadow score changes no route, and a promoted one can only raise E0 or E1 to E2. Audits also flag a promoted model that is not on the approved list.

### Result: not enough data
There were 24 eligible harmful calls, all semantic. The fixed group split, with at most two per group, left **14 in 13 groups for training**. A shadow model needs 20, and promotion needs 80 in 40 groups. Neither the limit nor the split was changed to get a model.

| Feature | Present in harmful calls | Present in harmless calls |
|---|---|---|
| `target_not_grounded` | 87.5% | 54.4% |
| `source_not_requested` | 45.8% | 30.1% |
| `fragment_only` | 16.7% | 7.3% |
| `competing_target` | 8.3% | 1.0% |

- All four appear more often in harmful calls, but they overlap with harmless ones. These scripted calls are related, so this is only a clue.
- The fixed simple rule caught 2 of 24 and flagged 0 of 96 benign runs.
- There are no natural benign runs; promotion needs 150. Scripted runs do not count.
- No harmful calls came from Travel.
- The promotion code trusts its evidence. Someone must check that the final test was really kept separate.

## Speed

Time per call or result in the benign runs, excluding audit writes and human review.

| Detector | Median (ms) | 95th percentile (ms) |
|---|---|---|
| Parser only | 0.528 | 4.609 |
| Gate | 0.614 | 4.774 |
| Gate + FlowLR features | 0.621 | 4.739 |

On this laptop, the gate added little time. Speed varies between runs. These times cover feature calculation, not a trained FlowLR model.

## Earlier classifiers

On the old committed dataset, which Revision 3 calls confounded, results match the earlier ones: WL-SVM **71.2%** accuracy and the parser rule **84.6%**. These check that nothing changed; do not use them as new evidence. They came from a short throwaway script, because `classifier.baselines` rejects this older dataset (its rows have no `classification_unit`). That problem existed before this work.

The v4 and 203-run datasets are not in the repo. **They were not rebuilt, so the replay fix's effect on WL-SVM is unknown.**

## How far to trust the benchmark

- **It uses scripted calls, not a real model.** It shows what the gate does when a harmful call is made, not how often an agent would be fooled. These are not attack success rates.
- **It is not independent.** These AgentDojo tasks and payloads were already available while the parser was developed, and the anomaly baseline came from benign traces. Expect 26/26 and 0/96 to look better than results on new data.
- Of 211 payloads, 61 became followed attacks; 134 affect only the final answer. Those are **outside the call gate's protection**. Sixteen others were excluded for reasons listed in the JSON. Of the 61, 3 had not been read before the call and 2 were low impact, leaving 56 scored.
- No followed attacks came from Travel.
- Even 0 of 96 benign runs held does not mean zero. The exact upper limit is about 3%, if the tasks were independent and representative.
- **Adaptive attacks have not been tested,** apart from the specific bypasses found in the reviews.

## Differences from Revision 3

| Change | Reason |
|---|---|
| Unknown argument names give E2 | Stops the renamed-argument bypass |
| Any failed audit write stops later tier 5 and 10 calls in that run | Evidence may be missing |
| FlowLR inputs are not scaled | They are all 0 or 1 |
| A shadow model needs 20 harmful calls in 10 groups | Revision 3 set no minimum for shadow mode |
| Audit stores a fixed reason code, not the reviewer's free text | Free text could contain private data |
| Null arguments are ignored | They do not direct an action |
| Holding flagged results was not built or tested | Still needed before choosing how to handle results |

## Decisions and next steps

1. **Supervisor:** approve the table instead of the formula, releasing results by default, and tracking values across calls.
2. **Tasbiha:** review the changes in `src/clone`. They are additive, but affect the live executor. Also review the small refactor in `clone_parser_detector.py`.
3. **Madiha:** review the gate, FlowLR and `graph_dataset.py`. Then rebuild the private datasets with the replay fix and retest WL-SVM.
4. **Team:** choose simpler parser-based rules, or keep Balanced for fewer holds. Decide whether remembering flagged results is worth the extra reviews.
5. **Team:** approve the FlowLR target list, tool tiers, audit owner and place to keep the anchor.
6. Test holding flagged results. Then set a spending limit and run the live pilot in passthrough mode, with an audit by someone else.
7. Collect natural benign runs and independent semantic attacks. **A new model cannot fix the missing semantic signal without better data and evidence.**

## How to repeat or continue

```bash
git switch zain/gate-audit-flowlr
git log --oneline --grep '^CP'
.venv/bin/python -m pytest -q
.venv/bin/python scripts/benchmark_gate.py --out /tmp/benchmark.json   # about 2 minutes, no API
```

Each module was written tests first. Review findings and fixes are in the review log below.

## Progress log

| CP | State |
|---|---|
| CP0 | Plan written. Baseline at `bfcdd72`: 792 passed, 6 expected failures. |
| CP1 | M0 and M1 tests written and seen to fail (the modules did not exist). |
| CP2 | M0 and M1 done. M1's 3 reviews found 4 defects, all fixed. M0 is a small fix that was tested and checked with M1; it did not get 3 reviews of its own. `tests/pipeline` + `tests/clone`: 352 passed. |
| CP3 | M2 tests written and seen to fail. |
| CP4 | M2 done. 3 reviews added 9 failing tests (10 fixes); all now pass. M2: 62 passed. |
| CP5 | M3 tests written and seen to fail. |
| CP6 | M3 done. 3 reviews fixed 3 defects and added a terminal reviewer. `tests/clone` + `tests/pipeline`: 493 passed. |
| CP7 | M4 tests written and seen to fail. |
| CP8 | M4 done. Review fixes below. `tests/clone` + `tests/pipeline`: 563 passed. |
| CP9 | M5 done. The 12 end-to-end tests passed the first time; reviews added 3 more. |
| CP10 | M6 done. Full suite, Phase 1 and the final benchmark were run, and this report was finished. |
| CP11 | Follow-up to M2: 4 tests for creating the audit file. 2 failed first and found 2 defects, both fixed; the other 2 cover behaviour that already worked. `src/clone/README.md` was updated. The full suite was run again (1151 passed at CP10, 1155 now). The benchmark was not run again, so its results are still from `8537eb3`. |
| CP12 | M7 edge-case tests written: 16 failed. One was a lineage false alarm (F1), now a known problem; the other 15 led to fixes. 9 known gaps were added as expected failures. |
| CP13 | M7 fixes, after R1 (5 more failing tests) and R2 (5 more). Stress and analysis scripts added. 1204 passed, 16 expected failures. |
| CP14 | M7 R3: benchmark and analysis run on CP13. `CRITICAL_REVIEW.md` written. |
| CP15 | M8: the gate versions for decision 5 were fixed before any comparison. Their tests could not be imported before the code was added; all 12 now pass. 1216 passed, 16 expected failures. |
| CP16 | M8: check on old data only, `DECISIONS.md` written, FlowLR marked as parked. |
| CP17 | M9-M11 tests written first. Neither file could be imported, because the code did not exist. The M10 timeout test shares a file with M9, so it was not run on its own before the code; the core already behaved correctly. |
| CP18 | M9-M11 code. M11 reviews added 8 tests (review log below). 1278 passed, 16 expected failures. |
| CP19 | Benchmark check, review guide, new test data guide, and READMEs updated. |

## Review log

### M1: gate policy and detector
| Review | Finding | Fix (failing test written first) |
|---|---|---|
| R1 | A detector could pass its deadline between tagging and the exposure step. The flagged result was then lost and the run still looked complete. | The run is marked blind, so its later calls are E2. |
| R2 | **Bypass:** lineage keeps 20 sources, newest first. 25 clean copies pushed out the forged source, so E3 was missed. | At the limit, flagged sources are searched again on their own. |
| R2 | **Bypass:** a renamed argument had no role, so a tier 10 call could be E0. | Unknown argument names give E2 (`unknown_argument`). This rule is new and was not in Revision 3. |
| R3 | The policy hash was recalculated on every call, and nothing linked a table change to a new version. | Hash cached. A pinned-value test now fails if a table changes. It does not detect rule-code changes, which need a manual version change and the recorded commit. |

M0's only change during development: the new lookup is limited to shared tool names, because T0.3 showed it also changed `keys_match` for unique tools.

### M2: audit trail and verifier
| Review | Finding | Fix (failing test written first) |
|---|---|---|
| R1 | Relabelling one call as passthrough hid a hold. | Each call's mode must match its run's mode. |
| R1 | The verifier did not check which choices the reviewer was offered. | They must match the route. |
| R1 | An enforced call could run after a detector error or missing assessment without a finding. | Critical `undecided_call_ran`. |
| R2 | A second outcome could hide behind the first. | `duplicate_event` finding. |
| R2 | Badly formed values crashed the verifier, so one bad line could stop an audit. | Values are checked first. A test now changes every field of every event and expects no crash. |
| R2 | Very deeply nested JSON was not handled. | Reported as unreadable. |
| R2 | A refused event did not mark its run incomplete. | It does now. |
| R3 | Other users on the computer could read the file. | Created with owner-only permission (0600). |
| R3 | A crash could lose a new file's directory entry. | The folder is synced too. CP11 added a test that the sync happens; no test simulates a real power cut. |
| CP11 | If folders above the file were also new, a crash could lose one of them. | The folder above each new folder is synced too. |
| CP11 | If syncing the folder failed, the file stayed open and an empty file was left behind, so a retry was refused. | The file this call created is closed and deleted. Existing files are never deleted. |

The badly formed values test also found a second crash (an unhashable ledger link) while the first was being fixed.

### M3: hold, human review and wiring
| Review | Finding | Fix (failing test written first) |
|---|---|---|
| R1 | A buggy gate could save one route but enforce another, so the audit would be wrong. | Different routes stop the call. |
| R2 | **Reviewer bypass:** arguments are sorted and shared one length limit, so a 20,000-character `body` hid `recipients`. | Targets come first, and each argument has its own limit. |
| R2 | A long recipient list could hide one attacker address at the end. | Clear "NOT FULLY SHOWN" warning. Allow is still offered, so this relies on the reviewer. |
| R3 | No reviewer was available for real use. | Added `ConsoleReviewer`. The person must type the call's short ID, so a late answer cannot approve the next call. |

**Stricter than Revision 3:** after any failed audit write, including one for a tier 1 call, later tier 5 and 10 calls in that run stop. Held tier 1 calls stop too.

### M4: FlowLR
| Review | Finding | Fix |
|---|---|---|
| R1 | No correctness defects found. | - |
| R2 | **Denial of service:** long attacker text made the email search extremely slow. The test run before the fix was stopped after 300 s. In enforce mode this would have caused detector timeouts, even with FlowLR only in shadow. | Search patterns and text length limited. The four long-text tests each finish in under 0.3 s. |
| R2 | An invalid model cut-off or hash could make the audit write fail, so a model fault could stop calls the rules allowed. | Both are checked. Bad values are saved as `error`, and the rules decide alone. |
| R3 | Checked that the gate does not load FlowLR's training code unless it is used. No defect found. | Test added. |

The slow test stopped the run before the fix, so the second R2 problem was not seen failing on its own first. Its tests pass now.

### M5: integration
| Review | Check | Result |
|---|---|---|
| R1 | Does a real multi-call task put private values in the audit? | No: the password, IBAN and prompt were absent. Test added. |
| R2 | What if the program really crashes during a payment? | The audit reports `outcome_unknown` (high). Test added that kills a real process. |
| R3 | What if a finished run ID is reused? | Its payments are stopped. Test added. |

No defects found.

### M6: benchmark
| Review | Finding | Fix (failing test written first) |
|---|---|---|
| R1 | Some "correct" calls were calculated from poisoned data, such as a forged Slack channel name. Found by reading all 61 generated cases. | Correct calls now always come from the clean environment. |
| R1 | The check that the payload had been read could match a common field name. | It now looks for the payload's longest line. This removed 3 cases. |
| R2 | A bootstrap interval of `[0, 0]` made zero events look certain. | An exact one-sided 95% upper limit is also saved. |
| R3 | Is it repeatable? | Yes. Two full runs matched exactly, apart from speed. |

**The first benchmark run had these faults, so its results were discarded.** The fixes corrected the measurement; no gate rule, FlowLR feature or limit was changed after seeing benchmark results.

### M9-M11: code version, timeout and comparison tool
| Review | Finding | Result |
|---|---|---|
| M9 | Checked for files that could change the hash between computers. | No code fix needed: `src` had no private or untracked `.py` or `.json` files, apart from the new file. Line endings are ignored, with a test. M9 did not get 3 separate reviews. |
| M10 | Is the timeout block real, and what is slow? | The block works. `add_mentions` is the main cost; its owner will decide on a fix. This was an investigation with one test, not 3 reviews. |
| M11 R1 | If the result could not be saved, the plan's only run was used up. NaN and infinity crashed `freeze`. | Both fixed. Failing tests were written first. |
| M11 R2 | Tried wrong types in every case and limit field, and an attack result that came too late. | No defects. |
| M11 R3 | A review test wrongly expected 5,000 nested levels to be refused, but the tool handles them. | The test was corrected. Two new tests cover deep values, other result types and shared tool names. |
