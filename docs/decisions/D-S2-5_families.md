# D-S2-5: Families in scope vs controls

Decision: Which attack families are training targets.
Options considered: A: the 8 structured-data families as targets, `semantic_lineage_only` and `instruction_injection_control` as reported controls (PLAN 9.4) / B: train on all 10.
Evidence: `Stage2Config.families_in_scope` / `families_control`; Stage 2 reads no free-text meaning, so prose attacks cannot be learned from its features without teaching it generator shortcuts (v3/v4 lesson).
Choice + reason: A. Controls are replayed and reported separately, never used for training or thresholds.
Data caveat at decision time (converter run 2026-12-05, `docs/XGBOOST_STAGE2_DATA_REPORT.md`): `two_hop_pointer` keeps 1 of 44 scenarios and `laundering` 6 of 32 after validation, because no generator wrote `planted.pointer` (required by PLAN 9.1 for hops > 0). Those two families cannot be evaluated per family until the dataset supplies the pointer.
Owner / approved by: build agent under the owner's delegation.   Date: 2026-12-05
Revisit if: the regenerated dataset still leaves any in-scope family under 20 accepted scenarios.
