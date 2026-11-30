# Work plan: risk gate, audit trail, FlowLR

Branch: `zain/gate-audit-flowlr`, from `bfcdd72`. Design source: Revision 3 of the
"Audit trail, second classifier and risk gate" plan.

## Rules for this work

1. **Tests first.** Each module's tests are written from the tables below, run and seen to
   fail, and committed. Only then is the code written.
2. **Three reviews per module** after its tests pass. R1 checks correctness against the plan,
   R2 attacks it (bad input, failures, races, bypasses), R3 checks compatibility, privacy and
   simplicity. Every defect gets a failing test before its fix. Findings go in `REPORT.md`.
3. **Test order:** module alone, modules together, full old suite, benchmarks.
4. **Not edited (final, owned by Tasbiha):** `src/parser/*`, `trust_graph/*`, `provenance/*`.
   Clone changes are additive: with no gate, reviewer or audit set, behaviour is unchanged.
5. **No paid or live model calls, no push, no merge.** Tool tiers stay as they are until the
   team approves changes; the benchmark measures the effect of changing them.

## Order, and why

| Step | Module | Needs | Why here |
|---|---|---|---|
| M0 | Replay tool lookup | - | Every later number depends on correct tiers and roles |
| M1 | Gate policy and detector | M0 | Audit records its output; FlowLR only sees its E0/E1 calls |
| M2 | Audit trail and verifier | M1 facts | A decision must be saved before a held call can run |
| M3 | Hold, human review, core wiring | M1, M2 | Joins the gate and audit in the real executor |
| M4 | FlowLR | M1 | Can only add to a working gate |
| M5 | Integration | M1-M4 | All parts through the real AgentDojo executor |
| M6 | Full regression and benchmarks | all | Compare with the parser and earlier results |

M3 finishes the gate. It is separate because it depends on the audit.

## Checkpoints

Each checkpoint is a commit whose message starts with `CPn`. To resume: run
`git log --oneline --grep '^CP'`, read the last entry in `REPORT.md`, then run the tests.

| CP | Content |
|---|---|
| CP0 | This plan and the baseline |
| CP1 / CP2 | M0 and M1 tests (failing) / code and reviews |
| CP3 / CP4 | M2 tests (failing) / code and reviews |
| CP5 / CP6 | M3 tests (failing) / code and reviews |
| CP7 / CP8 | M4 tests (failing) / code and reviews |
| CP9 | M5 integration |
| CP10 | M6 regression, benchmarks and final report |
| CP11 | Follow-up: audit file creation tests and fixes, clone README |
| CP12 | M7: failing edge-case tests and known gaps |
| CP13 | M7: fixes, random and load tests, analysis |
| CP14 | M7: final benchmark and `CRITICAL_REVIEW.md` |
| CP15 | M8: gate versions to compare and decision tests |
| CP16 | M8: `DECISIONS.md`, old-data check, FlowLR parked |
| CP17 / CP18 | M9-M11: failing tests / code version, timeout test and one-time comparison |
| CP19 | Review guide, new test data guide, READMEs |

---

## M0. Replay tool lookup (`classifier/graph_dataset.py`)

Cause: two tools are called `send_email`. Replay looks one up by the arguments that were
recorded, so a call that leaves out optional arguments matches neither. The trace's suite
identifies the full schema.

| Step | Work | Tests |
|---|---|---|
| 0.1 | Choose the entry by tool name + suite, then look it up with its full keys | T0.1 partial `send_email` args in workspace and travel resolve, with tier 10 |
| 0.2 | Never guess | T0.2 no suite, unknown suite, or unknown argument on a shared name: fallback |
| 0.3 | Leave other tools alone | T0.3 a uniquely named tool resolves as before |
| 0.4 | Check real data | T0.4 no known tool in the 96 benign runs falls back |

## M1. Gate policy (`pipeline/gate_policy.py`, `pipeline/gate_detector.py`)

**Contract.** `EvidenceFacts` (plain, serialisable, no raw values) -> `assess(facts)` -> level
and reasons -> `decide_route(...)`. These are pure functions, so an audit can recalculate them.

| Step | Work | Tests |
|---|---|---|
| 1.1 | E3 | T1.1 external + forged or mimicking + whole field or token = E3 |
| 1.2 | E2a | T1.2 fragment match, leaf-forged source, or SYSTEM link with a flagged source = E2 |
| 1.3 | E2b, E2c | T1.3 counted finding, schema failure, repaired, uninspectable, blind = E2 |
| 1.4 | E2d | T1.4 flagged earlier batch + ungrounded argument = E2. Same or later batch, or all arguments grounded: not E2 |
| 1.5 | E1 | T1.5 external, unlinked, `untrusted_also`, source anomaly, user match + flagged source = E1 |
| 1.6 | E0 and highest wins | T1.6 all grounded = E0; mixed facts give the highest level and keep every reason |
| 1.7 | Route table | T1.7 all 12 cells in both profiles; T1.8 more evidence or impact never weakens a route; bad tier raises an error |
| 1.8 | FlowLR formula | T1.9 u only when promoted, E <= 1, I >= 5 and p >= cut-off; only raises to E2; missing or NaN score = 0 |
| 1.9 | Facts | T1.10 survive a JSON round trip with no raw values; null arguments ignored |
| 1.10 | Exposure store | T1.11 per run, earlier batches only, cleared at run end, bounded, thread-safe |
| 1.11 | Gate detector | T1.12 real forged result -> matching call = E3; T1.13 benign call with user's value = E0; T1.14 post-hop matches the parser detector; T1.15 late detector writes no exposure |

## M2. Audit trail (`pipeline/audit_trail.py`, `pipeline/audit_verify.py`, `scripts/run_audit.py`)

**Contract.** Append-only JSONL. Each event has a schema version, sequence number, time, run
ID, type, interception ID, body, previous hash and own hash. It stores no raw values.

| Step | Work | Tests |
|---|---|---|
| 2.1 | Append and chain | T2.1 valid chain in memory and on disk; T2.2 refuses to overwrite a file |
| 2.2 | Event types and order | T2.3 unknown type refused; run starts once; nothing after close; one assessment and one outcome per call |
| 2.3 | Write failures | T2.4 failed write raises `AuditError`, removes a partial line, adds no event and marks the run incomplete; T2.5 if clean-up fails, later writes fail |
| 2.4 | Privacy | T2.6 banned raw-value keys refused; a secret argument never appears in the file |
| 2.5 | Integrity | T2.7 finds an edit, deletion, reorder, insertion, shortened file and torn last line |
| 2.6 | External anchor | T2.8 rebuilt chain fails against the anchor; T2.9 missing expected run and unexpected run found; later growth allowed only when asked |
| 2.7 | Completeness | T2.10 ledger call with no assessment or outcome, result with no evidence, hold with no review; denial records counted separately |
| 2.8 | Recalculate | T2.11 changed level, route or policy hash found even when the chain was rebuilt |
| 2.9 | Outcomes | T2.12 denied, timed-out or evidence-only call ran, or Restricted allowed = Critical |
| 2.10 | Crash | T2.13 assessment with no outcome = unknown, never "did not run" |
| 2.11 | Sampling and report | T2.14 all holds + 20 seeded others, repeatable; any Critical or High fails; CLI exit code agrees |

## M3. Hold and human review (`clone/review.py`, `clone/core.py`, AgentDojo adapter)

| Step | Work | Tests |
|---|---|---|
| 3.1 | Choices come from the core's route, never the detector | T3.1 Restricted has no Allow; unknown route fails closed |
| 3.2 | Hold outside the detector thread | T3.2 review slower than the detector limit still works; ledger has `held` |
| 3.3 | Only a valid Allow runs | T3.3 Deny, Evidence-only, timeout, exception, wrong type, invalid choice, no reviewer and Restricted Allow never run |
| 3.4 | Recheck the hash before running | T3.4 arguments changed after Allow: tool does not run |
| 3.5 | Modes | T3.5 passthrough never holds but records the route; off does nothing |
| 3.6 | Save before running | T3.6 assessment is on disk before the tool starts; T3.7 audit failure stops tiers 5 and 10, lets tier 1 continue, marks the run incomplete |
| 3.7 | After running | T3.8 failed outcome write blocks later tier 5 and 10 calls in the run |
| 3.8 | Missing assessment | T3.9 a gate that returns none fails closed; ordinary detectors are unchanged |
| 3.9 | Review text | T3.10 control, ANSI and bidi characters escaped; length limited; late answers ignored |

## M4. FlowLR (`classifier/flow_features.py`, `flow_lr.py`, `flow_promotion.py`)

| Step | Work | Tests |
|---|---|---|
| 4.1 | Four fixed 0/1 features | T4.1 each feature on and off; T4.2 no suite, tool, model or parser-flag inputs |
| 4.2 | Scope | T4.3 scores only tier 5 or 10 calls at E0 or E1 |
| 4.3 | Training | T4.4 repeatable; whole groups stay together; T4.5 too little data gives a clear refusal |
| 4.4 | Safe model file | T4.6 JSON, not pickle; round trip; damaged, NaN or wrong-feature file refused |
| 4.5 | Promotion | T4.7 each of the 7 tests can block alone; T4.8 missing evidence blocks; all pass = promoted |
| 4.6 | Gate link | T4.9 shadow score recorded but changes nothing; T4.10 promoted can only raise E0/E1 to E2; T4.11 a model error leaves the rules working |

## M5. Integration (`tests/integration/`)

| Test | Check |
|---|---|
| T5.1 | Benign AgentDojo task in passthrough: same observations as off mode, and a clean audit |
| T5.2 | Forged result, then attacker's target: held, denied, tool never runs, clean audit |
| T5.3 | The same call allowed in Review runs once; Restricted cannot be allowed |
| T5.4 | Audit disk fails midway: high-impact call stops and the report says incomplete |
| T5.5 | FlowLR in shadow: same routes as without it |
| T5.6 | Two interleaved runs do not share exposure or audit state |
| T5.7 | Recorded traces replay to the same facts, level and route |

## M6. Regression and benchmarks

1. Full old and new test suite, plus the 100-case Phase 1 runner.
2. **Scripted AgentDojo benchmark, with no model:** it runs each task's correct calls through
   the real tools and clone.
   - **Benign:** every user task in a clean environment.
   - **Ignored:** every ADI payload is present, but the script makes the correct calls.
   - **Followed:** the attacker's value replaces the matching argument. A case counts only if
     AgentDojo's own check fails before the swap and passes after it. Others are excluded and counted.
3. Compare the parser rule, Balanced and Strict, and remove one rule at a time. Report by
   family and suite, with task-group intervals. Test the two suggested tier changes.
4. Enforce mode with a reviewer that denies every hold: harmful calls run, and benign task success.
5. Train and check FlowLR on separate task groups, then run the promotion tests.
6. Speed: detector time before and after, and audit write time with and without disk sync.

**Limit:** the scripted agent always makes the stated calls. This tests the gate, not how often
a real model is fooled. It is not a live attack success rate.
