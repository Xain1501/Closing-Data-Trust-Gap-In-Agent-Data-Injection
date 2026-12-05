# Task: wire the new XGBoost classifier into the factory with the correct model path

For the agent doing this work. Written 2026-12-05. Read all of it before editing.
Ask the owner before any commit, merge or push. Full pipeline: `docs/XGBOOST_STAGE2_HANDOVER.md`.

## The rule
| Thing | Value |
|---|---|
| Model folder | `models/xgboost_stage2/xgboost-stage2/` |
| Model name | `xgboost-stage2` |
| Registry | `src/XGBoostStage2/models/hashes.json` |
| Old Stage 2 root (`stage2.shadow.MODELS`) | `models/stage2` (do not change it) |

`scripts/xgb_stage2/train.py`, `register.py` and `evaluate.py` already use
`models/xgboost_stage2`. The factory must load from the same place.

**The bug:** `Path(root) / "xgboost_stage2"` gives `models/stage2/xgboost_stage2`, so a
registered model is never found. Every call then keeps the gate's route and is logged
`stage2_unavailable`, with no crash.

## Step 1: find which state your tree is in
```powershell
git grep -n "XGB_STAGE2_MODEL\|xgboost_stage2" -- src/pipeline/factory.py
```
- Output contains `Path(root).parent / "xgboost_stage2"`: already fixed. Go to step 3.
- Output contains `Path(root) / "xgboost_stage2"`: add `.parent`. Go to step 3.
- No output (as on `origin/zain/stage2-prototype` at `56251bc`): the factory has no XGBoost
  wiring. Do step 2.

`src/XGBoostStage2/` must exist first. It is uncommitted in the worktree
`.claude/worktrees/lineage-forgery-evidence-review-9845f2`. If your tree does not have it,
stop and ask the owner. Do not rewrite it.

## Step 2: add the wiring to `src/pipeline/factory.py`
Below `DEFAULT_STAGE2_MODEL = DETECTOR.stage2_model`:
```python
XGB_STAGE2_MODEL = "xgboost-stage2"
```
Replace the body of `_verified_factory` (keep its `@lru_cache` and signature):
```python
    if name != XGB_STAGE2_MODEL:
        return gate_factory(name, Path(root), profile=profile)
    from XGBoostStage2.judge import build_judge

    def make() -> Any:
        return build_judge(GateDetector(profile), name, root=Path(root).parent / "xgboost_stage2")

    artifact = make().artifact          # None until a model is trained and registered
    identity = {} if artifact is None else {"name": name, "model_sha256": artifact.model_sha256}
    return make, identity
```
In `build_trust_pipeline`, after `detector = make_detector()`:
```python
        stage2_info = stage2_info or None
```
and replace the `stage2_enforce` line with:
```python
    metadata["stage2_enforce"] = (bool(_config.DETECTOR.stage2_enforce)
                                  and stage2_model not in (None, XGB_STAGE2_MODEL))
```
Other places:
- `src/classifier/config.py`: `stage2_model` default becomes `"xgboost-stage2"`.
- `src/clone/adapters/langgraph_agent.py`: after the `_verified_factory(...)` call, add
  `stage2_info = stage2_info or None`.
- `scripts/live_adi30.py`: its `--stage2-model` default stays `"agentdojo-lr"`.

The factory change alone is not the whole integration. `clone/core.py`,
`clone/evidence_card.py` and `pipeline/audit_verify.py` also changed (handover section 3.1).
Take them from the same worktree.

## Step 3: prove it
The test `test_pipeline_loads_a_registered_model_from_where_training_saves_it` is in
`tests/xgboost_stage2/test_end_to_end.py`.
```powershell
python -m pytest tests/xgboost_stage2 tests/pipeline/test_factory.py -q
```
Last result in the source worktree: 435 passed. LangGraph tests have not been run; run them
on `zain/stage2-prototype`.

## Done when
1. The test above passes.
2. A model root of `models/stage2` resolves to `models/xgboost_stage2`.
3. With no registered model, the pipeline still runs and keeps every gate route.

## Do not
- Do not move or rename `stage2.shadow.MODELS` or the old Stage 2 models.
- Do not edit `hashes.json` by hand; only `scripts/xgb_stage2/register.py` writes it, after
  training and owner approval.
- Do not pass a custom `model_root` unless `xgboost_stage2` sits beside it.
