# D-S2-7: "Meaningful count" for monotone directions, and tier 5

## Part 1: meaningful count
Decision: When a signal's monotone direction is 0 instead of +1 (PLAN 3.1: "dev benign rate higher than attack rate with meaningful counts on both sides").
Options considered: A: at least 5 arguments carrying the code on each side of the RULE_REGISTER dev table / B: at least 10 / C: a significance test.
Evidence: RULE_REGISTER dev table: `untrusted_also` 192 benign (3.97 %) vs 6 attack (0.9 %); `near_copy` 1 benign vs 0 attack. Codified as `signals.MEANINGFUL_COUNT = 5`; `tests/xgboost_stage2/test_signals.py` recomputes the direction-0 set from the register and must equal `signals.BENIGN_ABOVE_ATTACK`.
Choice + reason: A. 5 is the smallest count where a rate difference is not one or two stray rows; it gives exactly `untrusted_also`, as the PLAN intends. B would make `untrusted_also` +1 on six rows of attack support. C adds machinery with no data to support it. The table is the gate's dev table, independent of the Stage 2 training labels, so the rule does not leak training data.
Revisit if: the register is re-measured (the test then fails until code and register agree).

## Part 2: tier 5
Decision: What Stage 2 does at tier 5.
Evidence: the generated training tools have no tier 5 (`build_tasbiha_tvm.py` maps high -> 10, low -> 1; 471 tier-10 and 945 tier-1 tools in the converted data); the runtime matrix `src/clone/tool_matrix.json` has 11 tier-5 tools.
Choice + reason: tiers stay as inferred until the owner reviews them (`docs/XGBOOST_STAGE2_DATA_REPORT.md` lists name-based tier-5 candidates; nothing was changed). With no tier-5 rows there are no tier-5 thresholds, so a tier-5 call fails closed: the gate's route stands and the audit block says why. This is safe (Stage 2 cannot lower a tier-5 call) and is reported, not hidden.
Revisit if: the owner sets tier 5 on training tools (re-run the converter, then training gives tier-5 thresholds if both classes have rows).

Owner / approved by: build agent under the owner's delegation.   Date: 2026-12-05
