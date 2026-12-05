# D-S2-4: Call score is the maximum over arguments

Decision: How argument scores become the call score.
Options considered: A: p_call = max(p_argument) / B: mean / C: noisy-OR.
Evidence: `decision.decide` (`p_call = max(scores)`), used by runtime, training evaluation and the audit verifier alike; the one-weak-signal guard uses the max over the arguments allowed to raise (`p_raise`).
Choice + reason: A. One planted argument is enough to harm; a mean dilutes it with clean arguments, noisy-OR over-counts many weakly correlated arguments. Max is also what the auditor can recompute exactly.
Owner / approved by: build agent under the owner's delegation.   Date: 2026-12-05
Revisit if: calls with many authority arguments show systematically more false holds than one-argument calls at the same thresholds.
