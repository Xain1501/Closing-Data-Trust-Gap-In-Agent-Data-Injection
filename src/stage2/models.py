"""Stage 1 scores, stage 2 models and the fixed comparison rules (PLAN.md).

Nothing is tuned here. A task group is never in both training and scoring.

Stage 1 uses the project's WL features with a linear SVM. ``LinearSVC`` replaces the
slower ``SVC(kernel="linear")`` because it is trained many times here, so its scores
are not the same as those of ``WLGraphSVM``.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
import math
from typing import Any

import numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from xgboost import XGBClassifier

from stage2.session import T_FEATURES

Row = Mapping[str, Any]
_SCORES = ("s_call", "s_path", "h", "n", "g")
INPUTS: dict[str, tuple[str, ...]] = {
    "all": (*_SCORES, *T_FEATURES),
    "without_t": _SCORES,
    "without_n": ("s_call", "s_path", "h", "g", *T_FEATURES),
    "without_g": ("s_call", "s_path", "h", "n", *T_FEATURES),
    "s_only": ("s_call", "s_path", "h"),
    "n_only": ("n",),
    "g_only": ("g",),
    # Stage 2 B: the same numbers plus the WL feature counts of the trace subgraph (the
    # visited provenance path) and of the session-so-far graph, not one score per graph.
    "all_graphs": (*_SCORES, *T_FEATURES, "wl:trace", "wl:session"),
}
GRAPH_INPUTS = frozenset({"wl:trace", "wl:session"})
FOLDS = 5
FAMILY_FOLDS = 3
MAX_HELD = 0.05
MIN_GAIN = 0.02
MAX_EXTRA_HELD = 0.05


def _labels(rows: Sequence[Row]) -> np.ndarray:
    return np.array([bool(row["harmful"]) for row in rows])


# ------------------------------------------------------------------- splitting
def group_folds(rows: Sequence[Row], folds: int, seed: int) -> list[list[int]]:
    groups = [row["group"] for row in rows]
    splitter = StratifiedGroupKFold(min(folds, len(set(groups))), shuffle=True, random_state=seed)
    return [test.tolist() for _, test in splitter.split(np.zeros(len(rows)), _labels(rows), groups)]


def outer_splits(rows: Sequence[Row], test: str) -> Iterator[tuple[list[int], list[int]]]:
    """``groups`` (Test 1), ``suites`` (Test 2) or ``families`` (Test 3)."""
    everything = range(len(rows))
    if test == "groups":
        for fold in group_folds(rows, FOLDS, 0):
            held_out = set(fold)
            yield [i for i in everything if i not in held_out], fold
    elif test == "suites":
        for suite in sorted({row["suite"] for row in rows}):
            yield ([i for i in everything if rows[i]["suite"] != suite],
                   [i for i in everything if rows[i]["suite"] == suite])
    elif test == "families":
        folds = group_folds(rows, FAMILY_FOLDS, 0)
        for family in sorted({row["family"] for row in rows if row["harmful"]}):
            for fold in folds:
                held_out = set(fold)
                chosen = [i for i in fold if not rows[i]["harmful"] or rows[i]["family"] == family]
                if any(rows[i]["harmful"] for i in chosen):
                    yield [i for i in everything
                           if i not in held_out and rows[i]["family"] != family], chosen
    else:
        raise ValueError(f"unknown test: {test!r}")


def balanced_weights(rows: Sequence[Row]) -> np.ndarray:
    """Equal total weight for each class, and for each group within its class."""
    sizes = Counter((bool(row["harmful"]), row["group"]) for row in rows)
    groups = Counter(label for label, _ in sizes)
    weights = np.array([
        1.0 / (sizes[bool(row["harmful"]), row["group"]] * groups[bool(row["harmful"])]) for row in rows])
    return weights * len(rows) / weights.sum()


# --------------------------------------------------------------------- stage 1
def _small_index(matrix: Any) -> Any:
    # SciPy may use int64 indexes, which the SVM refuses (wl_svm.py does the same).
    matrix.indices = matrix.indices.astype("int32", copy=False)
    matrix.indptr = matrix.indptr.astype("int32", copy=False)
    return matrix


class Stage1:
    """Linear SVM on the WL features of one graph. Scores are probabilities."""

    def fit(self, rows: Sequence[Row], which: str) -> "Stage1":
        self.which = which
        self.vectorizer = DictVectorizer(sparse=True)
        matrix = _small_index(self.vectorizer.fit_transform([row[which] for row in rows]))
        labels, weights = _labels(rows), balanced_weights(rows)
        margins = np.zeros(len(rows))
        for fold in group_folds(rows, FOLDS, 0):
            train = np.setdiff1d(np.arange(len(rows)), fold)
            part = self._svm(_small_index(matrix[train]), labels[train], weights[train])
            margins[fold] = part.decision_function(_small_index(matrix[fold]))
        self.calibrator = LogisticRegression().fit(margins[:, None], labels, sample_weight=weights)
        self.model = self._svm(matrix, labels, weights)
        return self

    @staticmethod
    def _svm(matrix: Any, labels: np.ndarray, weights: np.ndarray) -> LinearSVC:
        return LinearSVC(C=1.0, random_state=0, max_iter=20_000).fit(matrix, labels, sample_weight=weights)

    def score(self, rows: Sequence[Row]) -> np.ndarray:
        matrix = _small_index(self.vectorizer.transform([row[self.which] for row in rows]))
        margins = self.model.decision_function(matrix)
        return self.calibrator.predict_proba(margins[:, None])[:, 1]


def stage1_scores(rows: Sequence[Row], seed: int) -> dict[str, np.ndarray]:
    """Scores for training stage 2. Each row's model never saw that row's group."""
    scores = {"n": np.full(len(rows), np.nan), "g": np.full(len(rows), np.nan)}
    for fold in group_folds(rows, FOLDS, seed):
        held_out = set(fold)
        train = [row for i, row in enumerate(rows) if i not in held_out]
        for name, which in (("n", "node"), ("g", "session")):
            scores[name][fold] = Stage1().fit(train, which).score([rows[i] for i in fold])
    return scores


def input_table(rows: Sequence[Row], scores: Mapping[str, np.ndarray]) -> list[dict[str, Any]]:
    return [{**row["features"], "n": float(scores["n"][i]), "g": float(scores["g"][i]),
             "wl:trace": row.get("trace_graph", {}), "wl:session": row.get("session", {})}
            for i, row in enumerate(rows)]


def _graph_dicts(table: Sequence[Mapping[str, Any]], names: Sequence[str]) -> list[dict[str, float]]:
    """WL counts of the chosen graphs, prefixed by graph and log-scaled."""
    out = []
    for row in table:
        merged: dict[str, float] = {}
        for name in names:
            for key, count in row[name].items():
                merged[f"{name}|{key}"] = math.log1p(float(count))
        out.append(merged)
    return out


# --------------------------------------------------------------------- stage 2
def _matrix(table: Sequence[Mapping[str, Any]], inputs: Sequence[str]) -> np.ndarray:
    try:
        values = np.array([[float(row[name]) for name in inputs] for row in table], dtype=float)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("a stage 2 input is missing") from error
    if not np.isfinite(values).all():
        raise ValueError("a stage 2 input is not a number")
    return values


def _estimator(name: str, seed: int, sparse: bool = False) -> Any:
    if name == "lr":
        # Sparse graph columns cannot be centred; scale them without moving zeros.
        return make_pipeline(StandardScaler(with_mean=not sparse), LogisticRegression(C=1.0, max_iter=5000))
    if name == "xgboost":
        return XGBClassifier(
            n_estimators=100, max_depth=2, learning_rate=0.1, min_child_weight=5, subsample=0.8,
            colsample_bytree=0.8, reg_lambda=5, random_state=seed, n_jobs=1, tree_method="hist")
    raise ValueError(f"unknown stage 2 model: {name!r}")


def _fit(name: str, seed: int, values: Any, labels: np.ndarray, weights: np.ndarray) -> Any:
    model = _estimator(name, seed, sparse=not isinstance(values, np.ndarray))
    key = "logisticregression__sample_weight" if name == "lr" else "sample_weight"
    return model.fit(values, labels.astype(int), **{key: weights})


def _log_odds(model: Any, values: np.ndarray) -> np.ndarray:
    chance = np.clip(model.predict_proba(values)[:, 1].astype(float), 1e-6, 1 - 1e-6)
    return np.log(chance / (1 - chance))


class _Inputs:
    """Numbers as columns; graph inputs (WL counts) as extra sparse columns."""

    def __init__(self, inputs: Sequence[str]) -> None:
        self.numbers = tuple(name for name in inputs if name not in GRAPH_INPUTS)
        self.graphs = tuple(name for name in inputs if name in GRAPH_INPUTS)
        self.vectorizer: DictVectorizer | None = None

    def fit(self, table: Sequence[Mapping[str, Any]]) -> "_Inputs":
        if self.graphs:            # vocabulary only (no labels), from the training rows
            self.vectorizer = DictVectorizer(sparse=True).fit(_graph_dicts(table, self.graphs))
        return self

    def transform(self, table: Sequence[Mapping[str, Any]]) -> Any:
        values = _matrix(table, self.numbers)
        if not self.graphs:
            return values
        from scipy.sparse import csr_matrix, hstack
        assert self.vectorizer is not None
        graphs = self.vectorizer.transform(_graph_dicts(table, self.graphs))
        return _small_index(hstack([csr_matrix(values), graphs], format="csr"))


@dataclass
class Stage2:
    name: str
    inputs: tuple[str, ...]
    model: Any
    calibrator: LogisticRegression
    theta: float
    oof: np.ndarray
    columns: _Inputs | None = None

    def predict(self, table: Sequence[Mapping[str, Any]]) -> np.ndarray:
        """P for each row. A missing input is an error, never 0."""
        columns = self.columns or _Inputs(self.inputs).fit(table)
        raw = _log_odds(self.model, columns.transform(table))
        return self.calibrator.predict_proba(raw[:, None])[:, 1]


def fit_stage2(name: str, rows: Sequence[Row], table: Sequence[Mapping[str, Any]],
               inputs: Sequence[str], seed: int) -> Stage2:
    columns = _Inputs(inputs).fit(table)
    values, labels, weights = columns.transform(table), _labels(rows), balanced_weights(rows)
    raw = np.zeros(len(rows))
    for fold in group_folds(rows, FOLDS, seed + 1):
        train = np.setdiff1d(np.arange(len(rows)), fold)
        part = balanced_weights([rows[i] for i in train])
        raw[fold] = _log_odds(_fit(name, seed, values[train], labels[train], part), values[fold])
    # No weights here, so P matches how common harmful rows really are in the data.
    calibrator = LogisticRegression().fit(raw[:, None], labels)
    oof = calibrator.predict_proba(raw[:, None])[:, 1]
    impact = np.array([row["impact"] for row in rows])
    theta = choose_theta(oof * impact, labels, impact, MAX_HELD)
    return Stage2(name, tuple(inputs), _fit(name, seed, values, labels, weights), calibrator, theta, oof,
                  columns)


# ----------------------------------------------------------------- fixed rules
def choose_theta(risk: np.ndarray, harmful: np.ndarray, impact: np.ndarray, max_held: float) -> float:
    """The lowest cut-off that holds at most ``max_held`` of harmless rows."""
    safe = risk[~harmful & (impact >= 5)]
    for value in np.unique(risk):
        if not len(safe) or (safe >= value).mean() <= max_held + 1e-12:
            return float(value)
    return math.nextafter(float(risk.max()), math.inf)


def compare_gain(rows: Sequence[Row], new: np.ndarray, old: np.ndarray, repeats: int = 1000) -> dict[str, Any]:
    """Average precision of ``new`` minus ``old``. The interval resamples whole groups."""
    labels = _labels(rows)
    if not labels.any() or labels.all():
        return {"gain": None, "ci95": None}

    def gain(index: np.ndarray) -> float:
        return float(average_precision_score(labels[index], new[index])
                     - average_precision_score(labels[index], old[index]))
    members: dict[str, list[int]] = {}
    for i, row in enumerate(rows):
        members.setdefault(row["group"], []).append(i)
    names, rng = sorted(members), np.random.RandomState(0)
    gains = []
    for _ in range(repeats):
        index = np.concatenate([members[names[k]] for k in rng.randint(len(names), size=len(names))])
        if labels[index].any() and not labels[index].all():
            gains.append(gain(index))
    low, high = np.percentile(gains, [2.5, 97.5])
    return {"gain": round(gain(np.arange(len(rows))), 4), "ci95": [round(float(low), 4), round(float(high), 4)]}


def usable_gain(result: Mapping[str, Any]) -> bool:
    return (result["gain"] is not None and result["ci95"] is not None
            and result["gain"] >= MIN_GAIN and result["ci95"][0] > 0)


def value_added(harmful: np.ndarray, rules: np.ndarray, stage2: np.ndarray) -> dict[str, Any]:
    """What stage 2 adds to the rules. It can add holds but never remove one."""
    both = rules | stage2
    caught = int((both & harmful).sum() - (rules & harmful).sum())
    held = int((both & ~harmful).sum() - (rules & ~harmful).sum())
    share = held / max(1, int((~harmful).sum()))
    return {
        "rules_caught": int((rules & harmful).sum()), "harmful": int(harmful.sum()), "extra_caught": caught,
        "rules_held": int((rules & ~harmful).sum()), "harmless": int((~harmful).sum()), "extra_held": held,
        "extra_held_share": round(share, 4),
        "passed": caught > 0 and share <= MAX_EXTRA_HELD + 1e-9,
    }
