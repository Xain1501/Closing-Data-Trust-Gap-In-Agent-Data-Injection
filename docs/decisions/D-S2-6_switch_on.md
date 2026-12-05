# D-S2-6: Switch-on sign-off

Decision: When Stage 2 starts changing routes in real runs.
Status: OPEN. Cannot be signed yet: there is no trained model (training waits for the dataset).
Conditions (all required):
1. Development results reviewed by the owner (per family, generator, domain, calibration, ablation arms).
2. Held-out opened once, after that review: harmful judged rows wrongly lowered <= miss_budget (1 %), harmless judged rows newly raised <= hold_budget (2 %), benign alerts cleared >= clear_target (30 %).
3. Model registered with `scripts/xgb_stage2/register.py` (never by hand); manifest reviewed.
4. End-to-end proof (handover R8) passes with the registered model and `GATE_AUDIT_KEY` set, with a clean `audit_verify`.
Until signed: the pipeline runs with no registered model, so every call keeps the gate's route (`stage2_unavailable`).
Owner / approved by: (owner signature pending)   Date: -
