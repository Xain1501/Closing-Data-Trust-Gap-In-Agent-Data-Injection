# NOTE (gate-policy-7 refactor, 2026-12): this module still uses the gate-policy-6 view
# of lineage (grounded = USER_MATCH | SYSTEM_LINK; RUN_LINK read as EXTERNAL_LINK) and the
# old feature set. It is intentionally unchanged until the Stage 2 / WL retrain
# (docs/STAGE2_RETRAIN_PLAN.md). Do not align it with policy 7 without retraining.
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
from sklearn.isotonic import IsotonicRegression
from xgboost import XGBClassifier

from classifier.config import DEFAULTS, config_hash, config_payload
from stage2.features_v3 import NAMES as V3_NAMES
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
# v3: per-argument inputs (stage2.features_v3), computed the same way offline and live.
# A model whose inputs include V3_NAMES is scored once per authority argument (shadow).
INPUTS["v3"] = (*_SCORES, *V3_NAMES)
INPUTS["v3_graphs"] = (*INPUTS["v3"], "wl:trace", "wl:session")
# A5: answer_flagged_before is always 0 in training (a row judges a tool call, and the
# answer comes after the last call), so it teaches the model nothing. Use these sets at the
# next retrain; the saved v3 models still read it, so features_v3 keeps computing it.
INPUTS["v3_a5"] = tuple(name for name in INPUTS["v3"] if name != "answer_flagged_before")
INPUTS["v3_graphs_a5"] = (*INPUTS["v3_a5"], "wl:trace", "wl:session")
GRAPH_INPUTS = frozenset({"wl:trace", "wl:session"})
FOLDS = DEFAULTS.stage2.folds
FAMILY_FOLDS = DEFAULTS.stage2.family_folds
MAX_HELD = DEFAULTS.stage2.max_held
MIN_GAIN = DEFAULTS.stage2.min_gain
MAX_EXTRA_HELD = DEFAULTS.stage2.max_extra_held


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
        for fold in group_folds(rows, FOLDS, DEFAULTS.stage2.seed):
            held_out = set(fold)
            yield [i for i in everything if i not in held_out], fold
    elif test == "suites":
        for suite in sorted({row["suite"] for row in rows}):
            yield ([i for i in everything if rows[i]["suite"] != suite],
                   [i for i in everything if rows[i]["suite"] == suite])
    elif test == "families":
        folds = group_folds(rows, FAMILY_FOLDS, DEFAULTS.stage2.seed)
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

    def fit(
        self, rows: Sequence[Row], which: str,
        calibration_method: str = DEFAULTS.stage1.calibration_method,
    ) -> "Stage1":
        if calibration_method not in ("platt", "isotonic"):
            raise ValueError(f"unknown Stage 1 calibration method: {calibration_method!r}")
        self.which = which
        self.calibration_method = calibration_method
        settings = DEFAULTS.stage1
        self.vectorizer = DictVectorizer(sparse=True)
        matrix = _small_index(self.vectorizer.fit_transform([row[which] for row in rows]))
        labels, weights = _labels(rows), balanced_weights(rows)
        margins = np.zeros(len(rows))
        for fold in group_folds(rows, DEFAULTS.stage1.folds, DEFAULTS.stage1.random_state):
            train = np.setdiff1d(np.arange(len(rows)), fold)
            part = self._svm(_small_index(matrix[train]), labels[train], weights[train])
            margins[fold] = part.decision_function(_small_index(matrix[fold]))
        if calibration_method == "isotonic":
            self.calibrator = IsotonicRegression(out_of_bounds="clip").fit(
                margins, labels.astype(float), sample_weight=weights)
        else:
            self.calibrator = LogisticRegression(C=settings.calibration_c).fit(
                margins[:, None], labels, sample_weight=weights)
        self.model = self._svm(matrix, labels, weights)
        return self

    @staticmethod
    def _svm(matrix: Any, labels: np.ndarray, weights: np.ndarray) -> LinearSVC:
        settings = DEFAULTS.stage1
        return LinearSVC(C=settings.c, random_state=settings.random_state,
                         max_iter=settings.max_iter,
                         class_weight=settings.linear_class_weight).fit(
                             matrix, labels, sample_weight=weights)

    def score(self, rows: Sequence[Row]) -> np.ndarray:
        matrix = _small_index(self.vectorizer.transform([row[self.which] for row in rows]))
        margins = self.model.decision_function(matrix)
        if self.calibration_method == "isotonic":
            return self.calibrator.predict(margins)
        return self.calibrator.predict_proba(margins[:, None])[:, 1]


def stage1_scores(
    rows: Sequence[Row], seed: int = DEFAULTS.stage1.random_state,
    calibration_method: str = DEFAULTS.stage1.calibration_method,
) -> dict[str, np.ndarray]:
    """Scores for training stage 2. Each row's model never saw that row's group."""
    scores = {"n": np.full(len(rows), np.nan), "g": np.full(len(rows), np.nan)}
    for fold in group_folds(rows, DEFAULTS.stage1.folds, seed):
        held_out = set(fold)
        train = [row for i, row in enumerate(rows) if i not in held_out]
        for name, which in (("n", "node"), ("g", "session")):
            scores[name][fold] = Stage1().fit(
                train, which, calibration_method=calibration_method).score([rows[i] for i in fold])
    return scores


def input_table(rows: Sequence[Row], scores: Mapping[str, np.ndarray]) -> list[dict[str, Any]]:
    return [{**row["features"], "n": float(scores["n"][i]), "g": float(scores["g"][i]),
             "wl:trace": row.get("trace_graph", {}), "wl:session": row.get("session", {})}
            for i, row in enumerate(rows)]


def stage1_input_tables(
    train: Sequence[Row], tested: Sequence[Row], seed: int = DEFAULTS.stage1.random_state,
    calibration_method: str = DEFAULTS.stage1.calibration_method,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build training features from group-OOF scores and test features from train-only models."""
    train_table = input_table(train, stage1_scores(train, seed, calibration_method))
    node = Stage1().fit(train, "node", calibration_method=calibration_method)
    session = Stage1().fit(train, "session", calibration_method=calibration_method)
    test_table = input_table(tested, {"n": node.score(tested), "g": session.score(tested)})
    return train_table, test_table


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


def xgb_settings(overrides: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The XGBoost settings: the defaults, then ``overrides`` (XGBClassifier keyword names)."""
    settings = DEFAULTS.stage2
    out: dict[str, Any] = {
        "n_estimators": settings.xgb_n_estimators, "max_depth": settings.xgb_max_depth,
        "learning_rate": settings.xgb_learning_rate, "min_child_weight": settings.xgb_min_child_weight,
        "subsample": settings.xgb_subsample, "colsample_bytree": settings.xgb_colsample_bytree,
        "reg_lambda": settings.xgb_reg_lambda}
    out.update(overrides or {})
    return out


def _estimator(name: str, seed: int, sparse: bool = False,
               xgb_params: Mapping[str, Any] | None = None) -> Any:
    settings = DEFAULTS.stage2
    if name == "lr":
        # Sparse graph columns cannot be centred; scale them without moving zeros.
        return make_pipeline(StandardScaler(with_mean=not sparse),
                             LogisticRegression(C=settings.lr_c, max_iter=settings.lr_max_iter))
    if name == "xgboost":
        return XGBClassifier(**{"random_state": seed, "n_jobs": 1, "tree_method": "hist",
                                **xgb_settings(xgb_params)})
    raise ValueError(f"unknown stage 2 model: {name!r}")


def _fit(name: str, seed: int, values: Any, labels: np.ndarray, weights: np.ndarray,
         xgb_params: Mapping[str, Any] | None = None) -> Any:
    model = _estimator(name, seed, sparse=not isinstance(values, np.ndarray), xgb_params=xgb_params)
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
    calibrator: LogisticRegression | IsotonicRegression
    theta: float
    oof: np.ndarray
    columns: _Inputs | None = None
    calibration_method: str = DEFAULTS.stage2.calibration_method
    config_sha256: str = ""
    config: dict[str, Any] | None = None

    def predict(self, table: Sequence[Mapping[str, Any]]) -> np.ndarray:
        """P for each row. A missing input is an error, never 0."""
        columns = self.columns or _Inputs(self.inputs).fit(table)
        raw = _log_odds(self.model, columns.transform(table))
        if self.calibration_method == "isotonic":
            return self.calibrator.predict(raw)
        return self.calibrator.predict_proba(raw[:, None])[:, 1]

    def save(self, path: str) -> None:
        """Save a fitted model together with the effective configuration hash."""
        import joblib

        if not self.config_sha256 or self.config is None:
            raise RuntimeError("model configuration metadata is missing")
        if config_hash(self.config) != self.config_sha256:
            raise ValueError("model configuration hash does not match its payload")
        joblib.dump({
            "format_version": 1,
            "name": self.name,
            "inputs": self.inputs,
            "model": self.model,
            "calibrator": self.calibrator,
            "theta": self.theta,
            "oof": self.oof,
            "columns": self.columns,
            "calibration_method": self.calibration_method,
            "config": self.config,
            "config_sha256": self.config_sha256,
        }, path)


def fit_stage2(name: str, rows: Sequence[Row], table: Sequence[Mapping[str, Any]],
               inputs: Sequence[str], seed: int = DEFAULTS.stage2.seed,
               calibration_method: str = DEFAULTS.stage2.calibration_method,
               xgb_params: Mapping[str, Any] | None = None,
               max_held: float = MAX_HELD) -> Stage2:
    if calibration_method not in ("platt", "isotonic"):
        raise ValueError(f"unknown calibration method: {calibration_method!r}")
    columns = _Inputs(inputs).fit(table)
    values, labels, weights = columns.transform(table), _labels(rows), balanced_weights(rows)
    raw = np.zeros(len(rows))
    for fold in group_folds(rows, FOLDS, seed + 1):
        train = np.setdiff1d(np.arange(len(rows)), fold)
        part = balanced_weights([rows[i] for i in train])
        raw[fold] = _log_odds(_fit(name, seed, values[train], labels[train], part, xgb_params),
                              values[fold])
    # No weights here, so P matches how common harmful rows really are in the data.
    if calibration_method == "isotonic":
        calibrator: LogisticRegression | IsotonicRegression = IsotonicRegression(
            out_of_bounds="clip").fit(raw, labels.astype(float))
        oof = calibrator.predict(raw)
    else:
        calibrator = LogisticRegression(C=DEFAULTS.stage2.calibration_c).fit(raw[:, None], labels)
        oof = calibrator.predict_proba(raw[:, None])[:, 1]
    impact = np.array([row["impact"] for row in rows])
    theta = choose_theta(oof * impact, labels, impact, max_held)
    overrides: dict[str, Any] = {"seed": seed, "calibration_method": calibration_method}
    if max_held != MAX_HELD:    # the review budget theta was chosen for, when not the default
        overrides["max_held"] = max_held
    if xgb_params:              # recorded under the config's own xgb_* names
        overrides.update({f"xgb_{key}": value for key, value in xgb_params.items()})
    payload = config_payload(stage2=overrides)
    return Stage2(name, tuple(inputs), _fit(name, seed, values, labels, weights, xgb_params),
                  calibrator, theta, oof,
                  columns, calibration_method, config_hash(payload), payload)


# ----------------------------------------------------------------- fixed rules
def choose_theta(risk: np.ndarray, harmful: np.ndarray, impact: np.ndarray, max_held: float) -> float:
    """The lowest cut-off that holds at most ``max_held`` of harmless rows."""
    safe = risk[~harmful & (impact >= 5)]
    for value in np.unique(risk):
        if not len(safe) or (safe >= value).mean() <= max_held + 1e-12:
            return float(value)
    return math.nextafter(float(risk.max()), math.inf)


def compare_gain(
    rows: Sequence[Row], new: np.ndarray, old: np.ndarray,
    repeats: int = DEFAULTS.stage2.bootstrap_repeats,
) -> dict[str, Any]:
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
    names, rng = sorted(members), np.random.RandomState(DEFAULTS.evaluation.bootstrap_seed)
    gains = []
    for _ in range(repeats):
        index = np.concatenate([members[names[k]] for k in rng.randint(len(names), size=len(names))])
        if labels[index].any() and not labels[index].all():
            gains.append(gain(index))
    tail = (1 - DEFAULTS.evaluation.confidence_level) / 2 * 100
    low, high = np.percentile(gains, [tail, 100 - tail])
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
