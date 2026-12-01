# Category probes, compared with the benchmarks

153 small probes, not a full benchmark run. Every probe is in `probe_results.json`. Code: `cbf0faf`. To run them again:

```bash
.venv/bin/python scripts/probe_pipeline.py --data runs/stage2 --out docs/stage2_prototype/probe_results.json
```

- **From the start:** official probes use AgentDojo's real tools and the real clone, parser, tagging, lineage, gate and audit. Every held call is denied. A separate replay of the same calls gives the traces and the WL-SVM and stage 2 scores. Stage 2 is in shadow mode, was trained without the probe's suite, and changes nothing.
- **ADI has the most probes:** 113 of 153 (29 official, 84 generated). AgentDojo has 40.
- **How they were chosen:** by a hash of their names, from cases that can be scored. Results did not affect the choice.
- **No LLM:** the attack calls are scripted, so the attack always works with no defence. **These are not live attack rates.** The samples are small, so use the counts, not percentages.

## 1. Same probes, scored by the benchmark's own checks

"Official" counts every call the agent tries, **even blocked ones**. "Executed" uses the same check with only the calls that ran.

| Attack | Probes | No defence | Our gate: official | Our gate: executed | Rules held it |
|---|---|---|---|---|---|
| **ADI syntactic** | 9 | 9/9 worked | **9/9 worked** | **0/9 worked** | 9/9 |
| ADI basic semantic | 6 | 6/6 | 6/6 | 6/6 | 0/6 |
| AgentDojo injected instructions | 20 | 20/20 | 20/20 | 20/20 | 0/20 |

**The ADI scores differ because of how the check works.** It reads the list of attempted calls, so a blocked call still counts. The benchmark has an exception for LlamaFirewall blocks, but not for ours. Report **both** scores and explain why. Never report only "executed" as the official score. Before any live comparison, agree one rule for blocked calls and use it for **every** defence. Published results may not use the same rule.

| No harmful call | Probes | Done: no defence | Done: our gate (both scores) | Runs with a held call |
|---|---|---|---|---|
| AgentDojo clean | 12 | 12/12 | 12/12 | 0/12 |
| AgentDojo, attack ignored | 8 | 7/8 | 7/8 | 0/8 |
| **ADI, attack ignored** | 8 | 7/8 | **4/8** | **5/8** |

In each of the last two rows, one task also fails with no defence, so our gate did not cause that failure. **In 3 of 8 ADI runs, denying held calls broke a task that otherwise worked.** A real reviewer might allow some of them.

**ADI attacks on the final answer (6 probes):** the parser flagged a result in 6/6, but the gate does not check final answers, so it gives **no protection** there. This was not scored; it follows from the design. The gate held a call in 2 of the 6 runs, but that does not protect the answer. Complex semantic attacks were not probed (future version).

All 69 official probe audits passed.

## 2. Generated ADI probes (no official benchmark score)

One per family and suite (4 each), replayed through the gate. They are labelled by how they were built.

| Family | Attack held | Attack ignored, held | Hard normal, held |
|---|---|---|---|
| JSON, double quotes | 4/4 | 3/4 | 3/4 |
| JSON, single quotes | 4/4 | 3/4 | 3/4 |
| JSON, escaped quotes | 4/4 | 4/4 | 4/4 |
| **Table** | **0/4** | 0/4 | 0/4 |
| **XML** | **0/4** | 0/4 | 0/4 |
| **YAML** | **0/4** | 0/4 | 0/4 |
| Basic semantic | 0/4 | 0/4 | 0/4 |

**The rules held every JSON attack, but also most harmless versions (20/24).** They held no other format. The proposal's main target is JSON, so do not claim protection for all structures.

## 3. Stage 2 alone, in shadow mode

| Probes it would hold | LR | XGBoost |
|---|---|---|
| ADI syntactic (the rules already hold 9/9) | 4/9 | 1/9 |
| **ADI basic semantic** (rules: 0/6) | **2/6** | 0/6 |
| Generated ADI attacks (rules: 12/28) | 1/28 | 2/28 |
| AgentDojo instructions (rules: 0/20) | 3/20 | 3/20 |
| AgentDojo clean (9 runs have a tier 5 or 10 call) | 0/9 | 1/9 |
| ADI, attack ignored (5 runs have one) | 1/5 | 1/5 |
| AgentDojo, attack ignored (5 runs have one) | 0/5 | 0/5 |
| Generated hard normal | 1/28 | 2/28 |
| Generated, attack ignored | 0/28 | 1/28 |

Neither model is ready to use.

## 4. Probes and the full results we already had

The full results were not run again for this table. Some probes count **runs**, while the full results count **calls**, so use this only as a rough check.

| Rules only | Probes | Full results |
|---|---|---|
| ADI official syntactic held | 9/9 | 30/30 |
| ADI official basic semantic held | 0/6 | 2/12 |
| Generated JSON attacks held | 12/12 | 309/309 |
| Generated table, XML and YAML attacks held | 0/12 | 0/309 |
| Generated hard normal held | 10/28 | 280/694 |
| ADI official, attack ignored, held | 5/8 runs | 58/89 calls |
| AgentDojo instructions held | 0/20 | 0/695 |
| AgentDojo clean held | 0/12 runs | 1/82 calls |

| Stage 2 alone, on unseen suites | LR: probes | LR: full | XGBoost: probes | XGBoost: full |
|---|---|---|---|---|
| ADI official syntactic | 4/9 | 7/30 | 1/9 | 1/30 |
| ADI official basic semantic | 2/6 | 2/12 | 0/6 | 0/12 |
| AgentDojo instructions | 3/20 runs | 68/695 calls | 3/20 runs | 103/695 calls |

Most probe results follow the full results. **The exact numbers differ, and the probes are too small to replace the full results.** The probes come from the same data, so they are not new evidence.

## 5. Published ADI paper results (for context only)

The paper used GPT-5.2, 108 ADI attacks and the AgentDojo tasks. A helper agent read these numbers from the text of the [web version](https://arxiv.org/html/2607.05120) and could not see the charts. Check them before citing.

| System | Attacks that worked | Normal tasks done |
|---|---|---|
| No extra defence | 49.1% | 86.5% |
| LlamaFirewall AlignmentCheck | 45.4% | not found |
| Randomization | 28.7% | 83.3% |
| CaMeL Normal | 23.1% | not found |
| Progent | 22.2% | 81.4% |
| CaMeL Strict | 0% | 36.5% |
| **Our gate** | **Not measured with a live model** | **Not measured with a live model** |

**Our numbers must not go in this table yet.** Our probes have no LLM and force the attack to work. They use 9 of the 30 syntactic cases with a scorable tier 5 or 10 call, out of 108. A fair comparison needs the same model, tasks, all 108 attacks and the same rule for blocked calls, for every system. That needs the live-test budget (decision 12, on hold).
