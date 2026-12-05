"""Dataset tooling for XGBoostStage2: scenario validator, replay, labels, rows (PLAN section 9).

Submodules are imported on demand (``from XGBoostStage2.dataset import schema``), not here:
``replay`` pulls in the whole gate pipeline and ``schema`` / ``labels`` must stay importable
without it.
"""
