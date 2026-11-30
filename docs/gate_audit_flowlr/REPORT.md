# Implementation report: risk gate, audit trail, FlowLR

## Progress log

| CP | State |
|---|---|
| CP0 | Plan written. Baseline at `bfcdd72`: 792 passed, 6 expected failures. |
| CP1 | M0 and M1 tests written and seen to fail (the modules did not exist). |
| CP2 | M0 and M1 done. 3 reviews found 4 defects in M1 and 0 in M0; all fixed. `tests/pipeline` + `tests/clone`: 352 passed. |

## Review log

### M1: gate policy and detector
| Review | Finding | Fix (failing test written first) |
|---|---|---|
| R1 | A detector could pass its deadline between tagging and the exposure step. The flagged result was then lost and the run still looked complete. | The run is marked blind, so its later calls are E2. |
| R2 | **Bypass:** lineage keeps 20 sources, newest first. 25 clean copies pushed out the forged source, so E3 was missed. | At the limit, flagged sources are searched again on their own. |
| R2 | **Bypass:** a renamed argument had no role, so a tier 10 call could be E0. | Unknown argument names give E2 (`unknown_argument`). This rule is new and was not in Revision 3. |
| R3 | The policy hash was recalculated on every call, and nothing linked a table change to a new version. | Hash cached. A pinned-value test now fails if a table changes. It does not detect rule-code changes, which need a manual version change and the recorded commit. |

M0's only change during development: the new lookup is limited to shared tool names, because T0.3 showed it also changed `keys_match` for unique tools.
