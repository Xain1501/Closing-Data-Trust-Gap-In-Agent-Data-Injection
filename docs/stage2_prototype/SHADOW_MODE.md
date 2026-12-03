# Stage 2 in the live run (shadow mode)

Zain's tasks 1 and 2: stage 2 runs on every tier 5 or 10 call during a real run, and its model is loaded only from a checked file. **Shadow mode:** stage 2's score is saved, but it never changes a decision, and reviewers never see it.

## How to turn it on
Pass `Stage2Shadow` to the executor instead of `GateDetector`:

```python
from stage2.shadow import gate_factory
make_gate, info = gate_factory("adi-lr")      # or "agentdojo-lr"
executor = TrustVerificationToolsExecutor(make_gate(), mode="enforce", ...)
```

Scripts: `live_probe.py --stage2-model adi-lr`, `run_defended(probe, make_gate)` in `probe_pipeline.py`, and `check_shadow.py`. Without a model, nothing changes.

## What happens for each call
`Session` (one per run, sharing the one gate) -> the call's inputs (`view_row`, the same as offline replay) -> stage 1 scores N and G -> `Stage2.predict` gives P -> `risk.combine(approved=False)` gives R = P x I -> saved as `stage2` in the assessment, so in the audit log and ledger.

```json
"stage2": {"status": "shadow", "p": 0.68, "r": 6.8, "theta": 6.38, "model_sha256": "182e...", "scores": {"s_call": 0.0, "n": 0.41, "g": 0.37, "...": 0}}
```

## Why it cannot change a decision
1. The gate makes the decision first, and stage 2 is only added to it afterwards. `combine` is always called with `approved=False`.
2. `load_verified` refuses any model marked approved.
3. The audit recalculates every route from the rule evidence alone. It also reports `stage2_not_shadow` if a record says anything other than `shadow` or `error`.
4. Reviewers: `stage2` is removed from the evidence on the review screen.
5. A stage 2 problem is saved as `status: "error"`, and the gate decides alone. A gate error still stops the call, as before. A run whose stage 2 history is incomplete (an error, or dropped to save memory) is not scored again.

## The model file (task 2)
`models/stage2/<name>/model.json` lists the SHA-256 of `model.joblib`, the training config and its hash, the training data file hashes, and the Python and library versions. `models/stage2/model_hashes.json` lists the hashes **the team has reviewed**. A model loads only if all of these match. This matters because loading a joblib file can run code.

- **The models:** `adi-lr` and `agentdojo-lr`. Both are LR on input set A, which Stage 2 B's fixed rules kept (`REPORT_B.md`), each trained on all rows of one dataset by `scripts/train_stage2.py`.
- **The artifacts** were regenerated from the current data under the repository-supported Python 3.13 environment: ADI 2,295 rows and AgentDojo 1,219 rows. Their hashes and training metadata are recorded in each model manifest and `model_hashes.json`.
- **Versions:** a model is refused if Python (major.minor), scikit-learn, xgboost, numpy or joblib differ from those it was saved with. The regenerated artifacts use Python 3.13, scikit-learn 1.9.1, xgboost 3.4.1, numpy 2.5.4 and joblib 1.6.0. If you use other versions, train your own model and add its hash to `model_hashes.json` after review.

## Checks
- `check_shadow.py`, on the 69 scripted probes that run through the executor, with each model: **every decision, route, executed call and audit was the same** with and without stage 2. There were no stage 2 errors, and it added about 2 s across all 69 probes. The 84 replay-only probes do not use the executor.
- The P values in `shadow_check.json` are **not results**: the probes overlap the training data. Stage 2's P is still badly calibrated on new suites (`REPORT_B.md`), so it must not be shown to reviewers or used for decisions.
- **The comparison was changed after its first run:** that run reported 54 differences. All of them were the random IDs that each run gives its calls, which also differ between two runs of the plain gate. The check now numbers these IDs in the order they first appear. Everything else must still match exactly.
- Tests: the full `tests/stage2` suite passes under Python 3.13.

## Not done
- No live AI run with shadow mode yet. That needs a token limit.
- No approval path: making stage 2 change decisions needs supervisor approval, calibration on new data, and a new version of this code.
- The cross-call dataset (`data/crosscall/`) has not been used to train or score these models.
