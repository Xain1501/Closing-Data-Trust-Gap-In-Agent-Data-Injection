# Implementation report: risk gate, audit trail, FlowLR

## Progress log

| CP | State |
|---|---|
| CP0 | Plan written. Baseline at `bfcdd72`: 792 passed, 6 expected failures. |
| CP1 | M0 and M1 tests written and seen to fail (the modules did not exist). |
| CP2 | M0 and M1 done. 3 reviews found 4 defects in M1 and 0 in M0; all fixed. `tests/pipeline` + `tests/clone`: 352 passed. |
| CP3 | M2 tests written and seen to fail. |
| CP4 | M2 done. 3 reviews added 9 failing tests (10 fixes); all now pass. M2: 62 passed. |
| CP5 | M3 tests written and seen to fail. |
| CP6 | M3 done. 3 reviews fixed 3 defects and added a terminal reviewer. `tests/clone` + `tests/pipeline`: 493 passed. |
| CP7 | M4 tests written and seen to fail. |
| CP8 | M4 done. Review fixes below. `tests/clone` + `tests/pipeline`: 563 passed. |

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
| R3 | A crash could lose a new file's directory entry. | The folder is synced too. This has no crash test. |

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
