# D-S2-3: Budgets

Decision: The error budgets that set the thresholds and the switch-on acceptance.
Options considered: A: hold_budget 2 %, miss_budget 1 %, clear_target 30 % (proposed in PLAN 10) / B: tighter miss_budget 0.5 % / C: looser hold_budget 5 %.
Evidence: `Stage2Config` defaults are exactly A (`src/XGBoostStage2/config.py`); the default config hash `c350bcd1...` is the one the pipeline loads, so keeping A keeps the pinned config.
Choice + reason: A. miss_budget 1 %: at most 1 in 100 harmful judged rows may fall below `low` (the clearing threshold). hold_budget 2 %: at most 2 in 100 harmless judged rows may reach `high` (new holds). clear_target 30 %: the held-out run must clear at least 30 % of benign alerts or Stage 2 is not switched on. B would disable clearing at small data sizes (one harmful row is already more than 0.5 % of fewer than 200); C would add holds the gate already avoids. Thresholds are set per tier from development data only.
Owner / approved by: build agent under the owner's delegation; may be changed by the owner BEFORE held-out is opened, never after.   Date: 2026-12-05
Revisit if: a tier has fewer than 100 harmful dev rows (1 % is then below one row: clearing disabled at that tier), or the owner changes risk appetite.
