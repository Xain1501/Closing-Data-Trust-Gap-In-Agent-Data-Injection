"""Stage 2 v3 inputs that the prototypes (stage2_prototypes.py) do not cover, for measurement.

The computation lives in ``stage2.features_v3`` (the one implementation the live Stage 2
and ``build_retrain_rows.py --v3`` use); see its docstring for each input. This module keeps
the names and a replay that returns the session for ``build_retrain_rows.py --prototypes``.

Not included, with reason: instruction-like text (left out by request).
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from stage2 import features_v3
from stage2.datasets import Step
from stage2_prototypes import replay_keep
from stage2.session import Session

NAMES = ("role_authority", "role_content", "role_identifier", "impact_5", "impact_10",
         "ledger_held_before", "ledger_review_before", "ledger_flagged_results_before",
         "vk_person", "answer_flagged_before")


def replay_v3(suite: str, prompt: str, steps: Sequence[Step]
              ) -> tuple[dict[str, Any], Session, dict[int, Any], list[str | None]]:
    """``replay_keep`` plus the gate route of every earlier call (the session keeps them too)."""
    row, session, raw = replay_keep(suite, prompt, steps)
    routes = [e.route for e in session._events[:-1] if e.direction == "pre"]
    return row, session, raw, routes


def v3_features(session: Session, routes: Sequence[str | None], argument: str,
                args: Mapping[str, Any], impact: int | None) -> dict[str, float]:
    """``routes`` is unused: ``features_v3`` reads earlier routes from the session."""
    del routes
    found = features_v3.features(session, argument, args, impact=impact, uns=0.0)
    return {name: found[name] for name in NAMES}
