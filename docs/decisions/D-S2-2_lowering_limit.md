# D-S2-2: Lowering limit and never restricted

Decision: How far Stage 2 may move a route.
Options considered: A: at most one step down (review -> alert, alert -> pass), raising only to review, never restricted / B: allow review -> pass / C: allow Stage 2 to set restricted.
Evidence: `decision.judged_route` / `banded_route`; the auditor allows exactly four changes (pass->review, alert->review, alert->pass, review->alert) and each only in its band.
Choice + reason: A. One step keeps a human-visible trace of every gate concern (a lowered review is still an alert). restricted stays with the gate, which owns strong evidence; a model score is not strong evidence. Any failure keeps the gate's route.
Owner / approved by: build agent under the owner's delegation; owner to confirm at D-S2-6.   Date: 2026-12-05
Revisit if: dev/held-out show that one-step lowering clears less than clear_target of benign alerts while two-step would stay within miss_budget.
