"""Stage 2's view of the WL stage (``src/wl_stage``). No WL logic lives here.

The labels, the backward subgraph, the WL-SVM scorer and its out-of-fold training are in
``wl_stage``; at runtime Stage 2 asks the WL detector (``wl_stage.detector``) for scores.
This module only adapts names and types for Stage 2: a ``Stage2Config`` becomes a
``WLConfig`` (iterations, C, seed, trace caps) and scores come back as Stage 2's
``WLScores``.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from classifier.wl_svm import GraphSnapshot
from wl_stage import labels as _labels
from wl_stage import scorer as _scorer
from wl_stage.walk import Walk

from .config import DEFAULT, Stage2Config
from .features import WLScores
from .trace import TraceVisit

label_v0 = _labels.label          # kept name: the policy-7 label (``wl_stage.labels``)


def backward_subgraph(visit: TraceVisit) -> GraphSnapshot | None:
    """The traced nodes with WL-stage labels, edges along the hops. ``None`` when empty."""
    return _scorer.subgraph(Walk(visit.nodes, visit.edges, visit.record.truncated, None,
                                 dict(visit.part_flags or {})))


def to_stage2(score: Any) -> WLScores:
    return WLScores(p=float(score.p), novelty=float(score.novelty))


class WLPathScorer(_scorer.WLPathScorer):
    """The WL stage scorer, built from a Stage 2 config, returning Stage 2 ``WLScores``."""

    def __init__(self, config: Stage2Config = DEFAULT) -> None:
        super().__init__(_scorer.WLConfig.from_any(config))

    def score(self, graph: GraphSnapshot | None) -> WLScores:     # type: ignore[override]
        return to_stage2(super().score(graph))


def out_of_fold_wl(graphs: Sequence[GraphSnapshot | None], labels: Sequence[int | bool],
                   groups: Sequence[str], folds: Any,
                   config: Stage2Config = DEFAULT, extra: Any = None) -> list[WLScores]:
    return [to_stage2(s) for s in _scorer.out_of_fold_wl(
        graphs, labels, groups, folds, _scorer.WLConfig.from_any(config), extra)]
