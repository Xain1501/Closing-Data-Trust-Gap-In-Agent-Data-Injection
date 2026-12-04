"""Prototype stage 2 inputs for measurement (``build_retrain_rows.py --prototypes``).

The computation now lives in ONE place, ``stage2.features_v3``, which the live Stage 2
and ``build_retrain_rows.py --v3`` use too. This module keeps the measurement view of it:
the prototype names including the raw ``sh_*`` / ``ctx_*`` shape values (not model inputs:
they overfit; the model gets their four pooled ``agg_*`` forms) for ``measure_prototypes.py``.

Unit: ONE argument of the call. Groups (prefix ``proto:``):
  pa_*   per-argument trace          fc_*   parser findings per kind (leaf and results)
  m_*    match strength and form     vk_*   value kind
  sh_*   shape of the source leaf    ctx_*  where the value sits in that text
  uns    user_named_source_only
"""
from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

from clone.core import DetectorContext
from stage2 import features_v3
from stage2.datasets import _MATRIX, Step, _matrix_entry
from stage2.features_v3 import CONTEXT, FINDINGS, FORMS, KINDS, PA, SHAPE
from stage2.session import Session, view_row

NAMES: tuple[str, ...] = (
    *(f"pa_{n}" for n in PA),
    *(f"fc_leaf_{k}" for k in FINDINGS), *(f"fc_res_{k}" for k in FINDINGS),
    "m_user_exact", "m_user_inexact", "m_whole_field", "m_token", "m_fragment", "m_sources",
    *(f"m_form_{f}" for f in FORMS),
    *(f"vk_{k}" for k in (*KINDS, "other")),
    *(f"sh_{s}" for s in SHAPE), *(f"ctx_{c}" for c in CONTEXT),
    "uns",
)
GROUPS = {
    "pa": tuple(n for n in NAMES if n.startswith("pa_")),
    "fc": tuple(n for n in NAMES if n.startswith("fc_")),
    "m": tuple(n for n in NAMES if n.startswith("m_")),
    "vk": tuple(n for n in NAMES if n.startswith("vk_")),
    "sh": tuple(n for n in NAMES if n.startswith(("sh_", "ctx_"))),
    "uns": ("uns",),
}


# ------------------------------------------------------------------ replay
def replay_keep(suite: str, prompt: str, steps: Sequence[Step]) -> tuple[dict[str, Any], Session, dict[int, Any]]:
    """``stage2.datasets.replay`` for the last step, keeping the session and the raw results
    (event index -> raw result). The session also keeps the raw results itself now."""
    session, view, raw = Session(), None, {}
    index = len(steps) - 1
    for number, step in enumerate(steps, 1):
        entry = _matrix_entry(_MATRIX, step.tool, set(step.args), suite)
        is_json = isinstance(step.result, (dict, list))

        def context(direction: str, **kw: Any) -> DetectorContext:
            return DetectorContext(direction, step.tool, f"call-{number}", entry, run_id="run",
                                   interception_id=f"{direction}-{number}", user_prompt=prompt,
                                   batch_id=number, **kw)
        view = session.call({"tool": step.tool, "args": step.args}, context("pre"))
        if number <= index and step.result is not None:
            raw[len(session._events)] = step.result
            session.result(json.dumps(step.result) if is_json else str(step.result), context(
                "post", raw_result=step.result, result_format="json" if is_json else "text"))
    assert view is not None
    return view_row(view), session, raw


# ------------------------------------------------------------------ features
def prototype_features(session: Session, raw: Mapping[int, Any], argument: str,
                       args: Mapping[str, Any], extra: Mapping[str, float]) -> dict[str, float]:
    """The prototype inputs of ``argument``, from ``stage2.features_v3`` (``raw`` is unused:
    the session keeps each result's raw value)."""
    del raw
    found = features_v3.features(session, argument, args, impact=None,
                                 uns=extra.get("user_named_source_only", 0.0), shape=True)
    return {name: found[name] for name in NAMES}
