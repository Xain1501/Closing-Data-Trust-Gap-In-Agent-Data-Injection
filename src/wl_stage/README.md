# WL-SVM stage (`src/wl_stage`)

```
clone -> parser/tagging -> lineage -> gate (gate-policy-7) -> WL stage -> Stage 2 (optional)
```

The WL stage scores, for every argument of every tool call, how much the history of that
value (the backward subgraph of the run) looks like known attacks. It **records only**: it
never changes the gate's route. It runs with or without Stage 2.

| File | Job |
|---|---|
| `labels.py` | node labels that follow the policy-7 tags (`LABEL_VERSION = wl-p7-1`) |
| `walk.py` | backward walk over the gate's event store; Stage 2's tracer uses the same walk |
| `scorer.py` | `WLConfig`, `subgraph`, `WLPathScorer`, `out_of_fold_wl` |
| `artifact.py` | save / register / load, own registry `models/hashes.json`, models in `models/wl_svm/<name>` |
| `detector.py` | `WLDetector`: wraps the gate, writes the `wl` block, `score_graph` for Stage 2 |

## Tag change fix
The old WL labels (`trust_graph.graph` v1/v2) were frozen at gate-policy-6 tags: `RUN_LINK`
folded into `EXTERNAL_LINK`, only `decoded`/`joined` link forms, and no `untrusted_also`,
`source_kind`, `match_strength` or `part_status`. The new labels keep all of them. The run
graph builder can use them too with `wl_label_scheme = "p7"` (opt-in; the old v1 default is
kept because old models were trained on it). Any WL model pins `label_version`; a model on
other labels is refused (`wl_policy_mismatch`).

## How it is wired
- `classifier/config.py`: `DETECTOR.wl_model = "wl-svm"` (None turns it off).
- `pipeline/factory.py` `wl_gate()`: `build_wl_detector(GateDetector(profile), wl_model)`.
  Without Stage 2 the clone calls this detector; with Stage 2, `build_judge` wraps it.
- LangGraph adapter: same `wl_gate()`.
- Run metadata records `wl_model` (name, sha256). Evidence card shows the WL score as context.

## Stage 2 calls it
Stage 2 holds no WL model. Its trainer saves the WL scorer it fitted as a WL-stage model
(`--wl-name`, default `wl-svm`) and pins `{"name", "sha256"}` in its own manifest (inside the
hashed file too). At runtime the judge asks the WL detector (`score_graph`) for `wl_p` /
`wl_novelty`; if the WL detector holds another model, the call fails closed
(`stage2_policy_mismatch`); if it holds none, `stage2_unavailable`. The gate's route stands.

## Train and register
```
python scripts/xgb_stage2/train.py rows.jsonl --name xgboost-stage2     # also saves models/wl_svm/wl-svm
python scripts/wl_stage/register.py wl-svm
python scripts/xgb_stage2/register.py xgboost-stage2
```
WL alone (no Stage 2): `python scripts/wl_stage/train.py rows.jsonl --name wl-svm`. A Stage 2
model pins the WL model it was trained with, so retraining WL alone means retraining Stage 2.
