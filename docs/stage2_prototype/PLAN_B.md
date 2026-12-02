# Stage 2 B: graph features and the trace: fixed rules

Saved **before** the datasets are rebuilt or any model is scored. Nothing below may change after results are seen. If a bug makes a result invalid, it is fixed and both the bug and the first result are reported.

## What changed (code)

1. **F5:** lineage uses an index instead of scanning every stored value per argument; mentions use single-token values in one pass per field. Evidence is identical (tested against the old scan).
2. **Shared incremental run graph** (`trust_graph.graph.RunGraph`): the batch builders and `Session` use one code path. The session graph seen at each call is the same as rebuilding it (tested on WL features).
3. **Trace subgraph:** the nodes and edges the trace walks (authority argument ← source field ← the call that fetched it ← its arguments).
4. **New trace features:** `forged_on_path`, `leaf_forged_on_path`, `mimicry_on_path`, `anomaly_on_path`, `mention_on_path`, `unlinked_after_untrusted`.
5. **Input set B (`all_graphs`):** the existing numbers (S_call, S_path, H, N, G, T) **plus the WL feature counts** of the trace subgraph and of the session-so-far graph (log-scaled, sparse).

## Data

Both datasets (AgentDojo, ADI) are rebuilt with this code by `scripts/build_stage2_data.py` (unchanged builder). Their hashes are recorded with the results. The four cross-call cases from the earlier test (XML→INI, YAML split IBAN, table→table, XML→base64, plus a clean control) are **not** in the training data; they are scored separately as a probe.

## Comparisons (same splits and gain test as `PLAN.md`)

Tests: **1** unseen tasks (5 grouped folds), **2** unseen suites. Metric: AP, with the 95% interval of the gain by group bootstrap (1,000 repeats, `compare_gain`).

| Rule | Passes only if, in Tests 1 **and** 2 for that dataset |
|---|---|
| **R1. B helps a model** | AP(B) − AP(A) ≥ 0.02 **and** the gain's 95% interval is above 0 |
| **R2. XGBoost beats LR (on B)** | AP(XGBoost, B) − AP(LR, B) ≥ 0.02 **and** the interval is above 0 |
| **R3. Keep one** | the R2 winner (LR if R2 fails), with input set B if R1 passes for it, else A |

R1 and R2 are judged per dataset. The model kept is the one R3 gives on **both** datasets; if they disagree, report both and keep LR (simpler), and say so.

Also reported, without changing any rule: calibration error on Test 2; held / caught counts at the existing θ rule; the probe cases' P and review decision for every model and input set.

## Limits stated in advance

- The datasets are the same studied data as the first prototype; this is development evidence, not a final test.
- The probe cases were written by us knowing the features; they show behaviour, not generalisation.
- Independent cross-call data (to be written by a teammate to the spec) is needed before any claim.
