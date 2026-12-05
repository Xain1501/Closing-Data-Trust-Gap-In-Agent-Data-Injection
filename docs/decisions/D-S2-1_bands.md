# D-S2-1: Bands (how much Stage 2 may change)

Decision: Which calls Stage 2 may change, and in which direction (PLAN 6.1).
Options considered: A: three bands as in PLAN 6.1 (fixed_hold / fixed_pass / judged) / B: let Stage 2 judge every call (no fixed bands) / C: raise only, never lower (the old shadow-style escalation).
Evidence: `src/XGBoostStage2/decision.py` `band_for`; tests `tests/xgboost_stage2/test_xgb_decision.py`; the auditor recomputes the band from the gate's own facts and refuses any change the band forbids (`pipeline/audit_verify.py` `xgb_change`, tests `tests/xgboost_stage2/test_audit_verify_xgb.py`).
Choice + reason: A. fixed_hold = call level 3, any argument at level 3, R1/R2/R3, or C1: the score is recorded and nothing changes (strong evidence and uninspected results stay with the rules). fixed_pass = tier 1, or call level 0 without M1: Stage 2 may only raise to review (no lowering of what is already pass). judged = everything else: raise to review, or lower one step. B would let a model reopen a level-3 hold; C keeps every benign alert and gives Stage 2 no value on false holds, which is half of its purpose.
Owner / approved by: decided by the build agent under the owner's delegation (2026-12-05: "take decisions on your own ... make judgement calls"); owner to confirm at D-S2-6.   Date: 2026-12-05
Revisit if: held-out shows a harmful call lowered from a level 1-2 review (would argue for fixed_hold at level 2), or tier-1 attacks appear in the data.
