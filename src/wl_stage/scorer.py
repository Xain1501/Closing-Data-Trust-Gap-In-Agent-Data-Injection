"""WL config, backward subgraph and the WL-SVM path scorer.

Reads:  walks (``wl_stage.walk``), training graphs with 0/1 labels and group keys.
Used by: the WL detector (runtime), the WL trainer, and Stage 2's trainer (out-of-fold WL
         columns) through ``XGBoostStage2.wl_path``.
Must never: be fitted on rows it later scores (``out_of_fold_wl`` fits inside each fold),
            read raw values, or hide the empty-graph case: an empty subgraph or a scorer that
            could not be fitted gives ``p`` = harmful base rate and ``novelty`` = 0.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from typing import Any

from sklearn.model_selection import StratifiedGroupKFold

from classifier.config import DEFAULTS
from classifier.wl_svm import GraphSnapshot, WLGraphSVM

from .labels import LABEL_VERSION, label
from .walk import DEFAULT_MAX_HOPS, DEFAULT_MAX_NODES, Walk

Split = tuple[Sequence[int], Sequence[int]]


@dataclass(frozen=True)
class WLConfig:
    iterations: int = 3
    c: float = 1.0
    seed: int = 20261205
    max_hops: int = DEFAULT_MAX_HOPS
    max_nodes: int = DEFAULT_MAX_NODES
    label_version: str = LABEL_VERSION

    def __post_init__(self) -> None:
        for name in ("iterations", "max_hops", "max_nodes"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")
        if not self.c > 0:
            raise ValueError("c must be > 0")

    @classmethod
    def from_any(cls, config: Any) -> "WLConfig":
        """A ``WLConfig`` as is, or one built from a Stage 2 config's WL and trace fields."""
        if config is None:
            return DEFAULT
        if isinstance(config, cls):
            return config
        return cls(iterations=config.wl_iterations, c=config.wl_c, seed=config.seed,
                   max_hops=config.max_trace_hops, max_nodes=config.max_trace_nodes)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WLConfig":
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def sha256(self) -> str:
        return sha256(json.dumps(self.to_dict(), sort_keys=True,
                                 separators=(",", ":")).encode()).hexdigest()


DEFAULT = WLConfig()


@dataclass(frozen=True)
class WLScore:
    p: float = 0.0
    novelty: float = 0.0


def subgraph(walk: Walk) -> GraphSnapshot | None:
    """The walked nodes with policy-7 labels and the walk's edges. ``None`` when empty
    (``GraphSnapshot`` refuses zero nodes)."""
    if walk.empty:
        return None
    lifted = getattr(walk, "part_flags", None) or {}
    return GraphSnapshot(node_labels={n.node_id: label(n.tag, lifted.get(n.node_id))
                                      for n in walk.nodes},
                         edges=walk.edges)


def _as_binary(labels: Iterable[Any]) -> list[int]:
    out = []
    for value in labels:
        if isinstance(value, bool) or value in (0, 1):
            out.append(int(value))
        else:
            raise ValueError(f"WL labels must be 0 (harmless) or 1 (harmful), got {value!r}")
    return out


class WLPathScorer:
    """``WLGraphSVM`` behind a small contract: graph (or ``None``) -> ``WLScore``."""

    def __init__(self, config: Any = None) -> None:
        self.config = WLConfig.from_any(config)
        self.mode = "unfitted"          # "svm" | "constant" | "unfitted"
        self.reason = ""
        self.base_rate = 0.0
        self.model: WLGraphSVM | None = None

    def fit(self, graphs: Sequence[GraphSnapshot | None], labels: Sequence[int | bool],
            groups: Sequence[str]) -> "WLPathScorer":
        if not (len(graphs) == len(labels) == len(groups)) or not graphs:
            raise ValueError("graphs, labels and groups must have the same non-zero length")
        y = _as_binary(labels)
        self.base_rate = sum(y) / len(y)
        self.model = None
        rows = [(g, v, str(k)) for g, v, k in zip(graphs, y, groups) if g is not None]
        if {v for _, v, _ in rows} != {0, 1}:
            return self._constant("one class among rows with a non-empty graph")
        smallest = min(sum(v == c for _, v, _ in rows) for c in (0, 1))
        folds = min(DEFAULTS.wl_svm.calibration_folds, smallest)
        if folds < 2:
            return self._constant("fewer than two rows in a class")
        if len({k for _, _, k in rows}) < folds or any(not k for _, _, k in rows):
            return self._constant("fewer groups than calibration folds")
        model = WLGraphSVM(iterations=self.config.iterations, c=self.config.c,
                           random_state=self.config.seed)
        try:
            model.fit([g for g, _, _ in rows], ["attack" if v else "benign" for _, v, _ in rows],
                      group_ids=[k for _, _, k in rows])
        except ValueError as error:
            return self._constant(f"svm refused the training part: {error}")
        self.model, self.mode, self.reason = model, "svm", ""
        return self

    def plain(self) -> "WLPathScorer":
        """A copy of this exact class (a subclass, e.g. Stage 2's adapter, becomes the base),
        so a saved WL model unpickles without importing the code that trained it."""
        out = WLPathScorer(self.config)
        out.mode, out.reason, out.base_rate, out.model = self.mode, self.reason, self.base_rate, self.model
        return out

    def _constant(self, reason: str) -> "WLPathScorer":
        self.mode, self.reason = "constant", reason
        return self

    def score(self, graph: GraphSnapshot | None) -> WLScore:
        if self.mode == "unfitted":
            raise RuntimeError("WLPathScorer must be fitted before scoring")
        if graph is None or self.mode == "constant" or self.model is None:
            return WLScore(p=self.base_rate, novelty=0.0)
        result = self.model.predict(graph)
        return WLScore(p=float(result.attack_probability), novelty=float(result.novelty_score))


def _make_splits(labels: Sequence[int], groups: Sequence[str], folds: int, seed: int) -> list[Split]:
    if len(set(groups)) < folds:
        raise ValueError("fewer groups than folds")
    splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)
    return [(tr.tolist(), te.tolist())
            for tr, te in splitter.split([[0]] * len(labels), list(labels), groups=list(groups))]


Extra = tuple[Sequence[GraphSnapshot | None], Sequence[int | bool], Sequence[str]]


def out_of_fold_wl(graphs: Sequence[GraphSnapshot | None], labels: Sequence[int | bool],
                   groups: Sequence[str], folds: int | Sequence[Split],
                   config: Any = None, extra: Extra | None = None) -> list[WLScore]:
    """Per-row scores from a scorer that never saw the row's group. ``folds`` is a count or
    explicit (train, test) splits covering every row exactly once as a test row.

    ``extra`` (graphs, labels, groups) are more training rows (e.g. response fields): each
    training part gets the extra rows whose group is NOT among that part's test groups."""
    cfg = WLConfig.from_any(config)
    n = len(graphs)
    if not (n == len(labels) == len(groups)) or n == 0:
        raise ValueError("graphs, labels and groups must have the same non-zero length")
    y = _as_binary(labels)
    splits = _make_splits(y, groups, folds, cfg.seed) if isinstance(folds, int) else list(folds)
    scores: list[WLScore | None] = [None] * n
    ex_g, ex_y, ex_k = extra if extra is not None else ((), (), ())
    ex_y = _as_binary(ex_y)
    for train, test in splits:
        held = {groups[i] for i in test}
        more = [j for j, k in enumerate(ex_k) if k not in held]
        scorer = WLPathScorer(cfg).fit(
            [graphs[i] for i in train] + [ex_g[j] for j in more],
            [y[i] for i in train] + [ex_y[j] for j in more],
            [groups[i] for i in train] + [ex_k[j] for j in more])
        for i in test:
            if scores[i] is not None:
                raise ValueError(f"row {i} is a test row in more than one split")
            scores[i] = scorer.score(graphs[i])
    missing = [i for i, s in enumerate(scores) if s is None]
    if missing:
        raise ValueError(f"rows never held out: {missing[:5]}")
    return scores          # type: ignore[return-value]
