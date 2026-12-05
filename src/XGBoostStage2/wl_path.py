"""WL-SVM score of an argument's backward subgraph (PLAN section 5).

Reads:  the nodes and edges the tracer visited (``trace.TraceVisit``: field tags, no values),
        training graphs with 0/1 labels and group keys, the config (WL iterations, C, seed).
Used by: the model trainer (``out_of_fold_wl`` gives leakage-free ``wl_p`` / ``wl_novelty`` for
         training rows) and the runtime (a ``WLPathScorer`` fitted on all training rows).
Must never: be fitted on rows it later scores (the trainer fits it inside each fold), read raw
            values, put a tool name, path or depth in a node label, or hide the empty-graph
            case (it returns the training base rate and novelty 0, documented below).

Labels (v0). The node label is the existing ``trust_graph.graph._label_v2`` recipe (trust,
provenance, role, lineage, value type, forgery/mimicry/anomaly flags, decoded/joined forms:
no depth, no direction, no tool name, no path) with ONE change: ``RUN_LINK`` keeps its own
label. The shared function maps RUN_LINK to EXTERNAL_LINK so that old trained graph models see
unchanged inputs; this WL model is new, so it has no old input to protect and laundering
(RUN_LINK pointing back at tainted data) stays visible to it. The recipe is copied here, not
patched in graph.py, because that module is shared and must not change.

Fallbacks, all returning a constant ``p`` = fraction of harmful training rows and
``novelty`` = 0 (a constant carries no novelty information):
  * empty subgraph (no sources, PLAN E9);
  * a scorer that could not be fitted: one class only in the training rows, too few rows
    per class or too few groups for the SVM's calibration folds (``WLPathScorer.mode`` is
    then ``"constant"`` and ``reason`` says why). This happens with small or one-sided
    out-of-fold training parts and is expected, not an error.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from sklearn.model_selection import StratifiedGroupKFold

from classifier.config import DEFAULTS
from classifier.wl_svm import GraphSnapshot, WLGraphSVM
from trust_graph.graph import _forgery_value

from .config import DEFAULT, Stage2Config
from .features import WLScores
from .trace import TraceVisit

Split = tuple[Sequence[int], Sequence[int]]        # (train indices, test indices)


def label_v0(field: Any) -> str:
    """WL node label: ``_label_v2`` with the raw lineage status (RUN_LINK is not remapped)."""
    provenance = getattr(field, "provenance", None)
    role = getattr(field, "role", None)
    lineage = getattr(field, "lineage_status", None)
    forms = sorted({item.match_form for item in getattr(field, "derived_from", ())
                    if getattr(item, "match_form", "equal") in ("decoded", "joined")})
    return ":".join((
        field.trust.value,
        getattr(provenance, "value", "legacy"),
        getattr(role, "value", "other"),
        getattr(lineage, "value", "unlinked"),            # the one change: no RUN_LINK mapping
        field.value_type,
        f"forgery={_forgery_value(field)}",
        f"mimicry={str(bool(getattr(field, 'has_mimicry', False))).lower()}",
        f"anomaly={str(bool(getattr(field, 'has_anomaly', False))).lower()}",
        f"derived={'+'.join(forms) or 'none'}",
    ))


def backward_subgraph(visit: TraceVisit) -> GraphSnapshot | None:
    """The traced nodes with v0 labels, edges along the hops. ``None`` when empty.

    ``GraphSnapshot`` refuses zero nodes, so "no sources" is ``None`` here and every
    consumer (scorer, trainer) treats it as the documented empty-graph case.
    """
    if visit.empty:
        return None
    labels = {node.node_id: label_v0(node.tag) for node in visit.nodes}
    return GraphSnapshot(node_labels=labels, edges=visit.edges)


def _as_binary(labels: Iterable[Any]) -> list[int]:
    out = []
    for label in labels:
        if isinstance(label, bool) or label in (0, 1):
            out.append(int(label))
        else:
            raise ValueError(f"WL labels must be 0 (harmless) or 1 (harmful), got {label!r}")
    return out


class WLPathScorer:
    """``WLGraphSVM`` behind the Stage 2 contract: graph (or ``None``) -> ``WLScores``."""

    def __init__(self, config: Stage2Config = DEFAULT) -> None:
        self.config = config
        self.mode = "unfitted"          # "svm" | "constant" | "unfitted"
        self.reason = ""                # why the scorer is constant, when it is
        self.base_rate = 0.0            # fraction of harmful training rows (all rows)
        self.model: WLGraphSVM | None = None

    def fit(self, graphs: Sequence[GraphSnapshot | None], labels: Sequence[int | bool],
            groups: Sequence[str]) -> "WLPathScorer":
        """Fit on one training part. ``labels``: 1 = harmful. ``groups``: scenario ids.

        Empty graphs (``None``) count toward the base rate but cannot train the SVM.
        """
        if not (len(graphs) == len(labels) == len(groups)) or not graphs:
            raise ValueError("graphs, labels and groups must have the same non-zero length")
        y = _as_binary(labels)
        self.base_rate = sum(y) / len(y)
        self.model = None

        rows = [(g, v, str(k)) for g, v, k in zip(graphs, y, groups) if g is not None]
        classes = {v for _, v, _ in rows}
        if classes != {0, 1}:
            return self._constant("one class among rows with a non-empty graph")
        smallest = min(sum(v == c for _, v, _ in rows) for c in (0, 1))
        folds = min(DEFAULTS.wl_svm.calibration_folds, smallest)
        if folds < 2:
            return self._constant("fewer than two rows in a class")
        if len({k for _, _, k in rows}) < folds or any(not k for _, _, k in rows):
            return self._constant("fewer groups than calibration folds")
        model = WLGraphSVM(iterations=self.config.wl_iterations, c=self.config.wl_c,
                           random_state=self.config.seed)
        try:
            model.fit([g for g, _, _ in rows],
                      ["attack" if v else "benign" for _, v, _ in rows],
                      group_ids=[k for _, _, k in rows])
        except ValueError as error:     # e.g. a class has too few groups for stratified folds
            return self._constant(f"svm refused the training part: {error}")
        self.model, self.mode, self.reason = model, "svm", ""
        return self

    def _constant(self, reason: str) -> "WLPathScorer":
        self.mode, self.reason = "constant", reason
        return self

    def score(self, graph: GraphSnapshot | None) -> WLScores:
        """``WLScores(p, novelty)``. Empty graph or constant mode: (base rate, 0)."""
        if self.mode == "unfitted":
            raise RuntimeError("WLPathScorer must be fitted before scoring")
        if graph is None or self.mode == "constant" or self.model is None:
            return WLScores(p=self.base_rate, novelty=0.0)
        result = self.model.predict(graph)
        return WLScores(p=float(result.attack_probability), novelty=float(result.novelty_score))


def _make_splits(labels: Sequence[int], groups: Sequence[str], folds: int, seed: int) -> list[Split]:
    if len(set(groups)) < folds:
        raise ValueError("fewer groups than folds")
    splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)
    return [(tr.tolist(), te.tolist())
            for tr, te in splitter.split([[0]] * len(labels), list(labels), groups=list(groups))]


def out_of_fold_wl(
    graphs: Sequence[GraphSnapshot | None],
    labels: Sequence[int | bool],
    groups: Sequence[str],
    folds: int | Sequence[Split],
    config: Stage2Config = DEFAULT,
) -> list[WLScores]:
    """Per-row ``WLScores`` from a scorer that never saw the row's group.

    ``folds`` is a fold count (grouped, label-stratified, seeded by ``config.seed``) or the
    trainer's own (train, test) index splits, so the WL scores follow the same outer folds as
    the XGBoost model. The splits must cover every row exactly once as a test row; otherwise
    a row would silently keep a placeholder score.
    """
    n = len(graphs)
    if not (n == len(labels) == len(groups)) or n == 0:
        raise ValueError("graphs, labels and groups must have the same non-zero length")
    y = _as_binary(labels)
    splits = _make_splits(y, groups, folds, config.seed) if isinstance(folds, int) else list(folds)
    scores: list[WLScores | None] = [None] * n
    for train, test in splits:
        scorer = WLPathScorer(config).fit([graphs[i] for i in train], [y[i] for i in train],
                                          [groups[i] for i in train])
        for i in test:
            if scores[i] is not None:
                raise ValueError(f"row {i} is a test row in more than one split")
            scores[i] = scorer.score(graphs[i])
    missing = [i for i, s in enumerate(scores) if s is None]
    if missing:
        raise ValueError(f"rows never held out: {missing[:5]}")
    return scores          # type: ignore[return-value]  # no None left after the check
