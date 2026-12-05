"""Constrained XGBoost for Stage 2: folds, grid search, calibration, thresholds, metrics.

Reads:  feature rows (``features`` schema order), binary labels, group keys (scenario ids),
        call tiers and a Stage2Config. Optionally per-row backward graphs plus two injected
        WL callables (see "WL interface" below).
Used by: training scripts, the artifact (stores the FittedStage2 pieces), the runtime judge
         (``predict_proba``, ``top_contributions``) and the evaluation scripts.
Must never: look at group keys when scoring, tune on anything but the training part of a
            split, fit calibration or thresholds on in-sample predictions, zero-fill a
            feature, or read anything outside its arguments (no files, no environment).

WL interface (wl_path.py is built separately; this module depends only on these shapes):
  * ``wl_oof(graphs, labels, groups, folds) -> Sequence[WLScores]``: one WLScores per row,
    each produced by a WL model fitted without that row's fold (``folds`` is the list of
    ``(train_idx, test_idx)`` pairs from ``grouped_folds``, indices into the given lists).
  * ``wl_fit(graphs, labels, groups) -> scorer`` with ``scorer.score(graph) -> WLScores``.

Nested training procedure (``fit_stage2``); nothing that scores a row has seen that row:
  1. Outer folds: ``grouped_folds`` over all rows (K = config.n_folds). They produce the
     out-of-fold (OOF) margins used for Platt calibration and the thresholds.
  2. For each outer fold, using ONLY its outer-training rows:
       a. WL (if graphs): ``wl_oof`` on the outer-training rows with inner grouped folds gives
          the WL columns the tree trains on; ``wl_fit`` on the same rows scores the outer test
          rows. The WL model therefore never saw an outer test row.
       b. Grid search: inner grouped folds are built from the outer-training groups only
          (config.inner_folds); the setting with the best pooled inner log-loss wins (ties to
          the smaller model). The outer folds are never reused for the search.
       c. The chosen setting is fitted on all outer-training rows and gives the margins of
          the outer test rows.
  3. Platt calibration and per-tier thresholds come from those outer OOF margins only.
  4. The final model repeats 2a-2c on all rows (inner folds from all rows) and is the one
     stored; its hyperparameters never influenced any OOF margin.
  Residual (mild, documented): within one outer-training part the WL columns of a row come
  from a WL model that saw the other inner folds' rows, the usual stacking dependence.

Determinism: one config seed drives folds, XGBoost and tie-breaks; ``n_jobs=1``.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import itertools
import math
from typing import Any

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
import xgboost as xgb

from . import features
from .config import DEFAULT, Stage2Config
from .decision import Band, Thresholds, TierThreshold, banded_route
from .features import NAMES, FeatureError, WLScores, monotone_vector, rows_to_matrix

# Numerical clip for log-loss only (not a tunable); every tunable lives in Stage2Config.
_MIN_P, _MAX_P = 1e-7, 1.0 - 1e-7

Estimator = str          # "xgb" | "logreg"
Row = Mapping[str, float]
Folds = list[tuple[np.ndarray, np.ndarray]]


# --- splits -------------------------------------------------------------------------------
def grouped_folds(groups: Sequence[Any], n_folds: int, seed: int) -> Folds:
    """Deterministic grouped K-fold: every group (scenario) lands in exactly one test fold.

    Groups are placed largest first into the currently smallest fold (ties by a seeded
    shuffle), so folds are balanced by rows and the same inputs always give the same folds.
    """
    labels = [str(g) for g in groups]
    unique = sorted(set(labels))
    if len(unique) < 2:
        raise ValueError("grouped folds need at least 2 distinct groups")
    k = min(n_folds, len(unique))
    sizes = {g: 0 for g in unique}
    for g in labels:
        sizes[g] += 1
    shuffled = np.random.RandomState(seed).permutation(len(unique))
    tiebreak = {unique[j]: rank for rank, j in enumerate(shuffled)}
    order = sorted(unique, key=lambda g: (-sizes[g], tiebreak[g]))
    fold_of: dict[str, int] = {}
    load = [0] * k
    for g in order:
        target = min(range(k), key=lambda f: (load[f], f))
        fold_of[g] = target
        load[target] += sizes[g]
    assignment = np.array([fold_of[g] for g in labels])
    idx = np.arange(len(labels))
    return [(idx[assignment != f], idx[assignment == f]) for f in range(k)]


def leave_one_out_splits(keys: Sequence[Any], groups: Sequence[Any] | None = None
                         ) -> list[tuple[Any, np.ndarray, np.ndarray]]:
    """Leave-one-<key>-out (generator, domain, family): ``[(held_value, train, test), ...]``.

    If ``groups`` is given, a scenario that spans two key values is an error: it would leak
    the held-out key into training through its sibling variants.
    """
    key_arr = np.array([str(k) for k in keys])
    if groups is not None:
        seen: dict[str, str] = {}
        for g, k in zip(groups, key_arr):
            if seen.setdefault(str(g), k) != k:
                raise ValueError(f"group {g!r} spans several key values; the split would leak")
    idx = np.arange(len(key_arr))
    return [(v, idx[key_arr != v], idx[key_arr == v]) for v in sorted(set(key_arr))]


# --- estimators ---------------------------------------------------------------------------
def _grid(config: Stage2Config) -> list[dict[str, Any]]:
    """The pre-registered grid, ordered smallest model first so ties resolve to the smaller."""
    combos = [
        {"max_depth": d, "n_estimators": n, "learning_rate": lr, "min_child_weight": mcw}
        for d, n, lr, mcw in itertools.product(
            config.grid_max_depth, config.grid_n_estimators,
            config.grid_learning_rate, config.grid_min_child_weight)]
    return sorted(combos, key=lambda p: (p["n_estimators"] * 2 ** p["max_depth"], p["max_depth"],
                                         p["n_estimators"], p["learning_rate"],
                                         p["min_child_weight"]))


def _make_xgb(params: Mapping[str, Any], config: Stage2Config, names: Sequence[str]
              ) -> xgb.XGBClassifier:
    return xgb.XGBClassifier(
        objective="binary:logistic", tree_method="hist", n_jobs=1, verbosity=0,
        random_state=config.seed, eval_metric="logloss",
        monotone_constraints=tuple(monotone_vector(names)),
        reg_lambda=config.reg_lambda, subsample=config.subsample,
        colsample_bytree=config.colsample_bytree, **params)


def _make_logreg(config: Stage2Config) -> Any:
    # Scaling matters for L2; the pipeline is one picklable object.
    return make_pipeline(StandardScaler(), LogisticRegression(C=config.logreg_c, max_iter=2000))


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30.0, 30.0)))


def _logloss(y: np.ndarray, margin: np.ndarray) -> float:
    p = np.clip(_sigmoid(margin), _MIN_P, _MAX_P)
    return float(-np.mean(y * np.log(p) + (1 - y) * np.log(1 - p)))


def _margin(est: Any, X: np.ndarray, kind: Estimator) -> np.ndarray:
    """Raw log-odds of an estimator (before Platt)."""
    if kind == "xgb":
        return np.asarray(est.predict(X, output_margin=True), dtype=np.float64)
    return np.asarray(est.decision_function(X), dtype=np.float64)


def _constant_margin(y_train: np.ndarray, n: int) -> np.ndarray:
    # A training fold with one class cannot fit a classifier; use its smoothed prior.
    m = float(y_train.sum())
    return np.full(n, math.log((m + 0.5) / (len(y_train) - m + 0.5)))


def _cv_margins_xgb(X: np.ndarray, y: np.ndarray, folds: Folds, config: Stage2Config,
                    names: Sequence[str], grid: list[dict[str, Any]],
                    w: np.ndarray | None = None) -> dict[tuple, np.ndarray]:
    """Out-of-fold margins for every grid point.

    Grid points that differ only in ``n_estimators`` share one fit: boosting is sequential,
    so the first n trees of a longer run are exactly the n-tree model. This halves the cost
    without changing any number.
    """
    keyed: dict[tuple, list[int]] = {}
    for p in grid:
        keyed.setdefault((p["max_depth"], p["learning_rate"], p["min_child_weight"]),
                         []).append(p["n_estimators"])
    out = {(d, lr, mcw, n): np.zeros(len(y))
           for (d, lr, mcw), ns in keyed.items() for n in ns}
    for train, test in folds:
        single = len(set(y[train])) < 2
        for (d, lr, mcw), ns in keyed.items():
            if single:
                for n in ns:
                    out[(d, lr, mcw, n)][test] = _constant_margin(y[train], len(test))
                continue
            est = _make_xgb({"max_depth": d, "n_estimators": max(ns), "learning_rate": lr,
                             "min_child_weight": mcw}, config, names)
            est.fit(X[train], y[train], sample_weight=None if w is None else w[train])
            for n in ns:
                out[(d, lr, mcw, n)][test] = est.predict(
                    X[test], output_margin=True, iteration_range=(0, n))
    return out


def _cv_margins_logreg(X: np.ndarray, y: np.ndarray, folds: Folds,
                       config: Stage2Config, w: np.ndarray | None = None) -> np.ndarray:
    out = np.zeros(len(y))
    for train, test in folds:
        if len(set(y[train])) < 2:
            out[test] = _constant_margin(y[train], len(test))
            continue
        fit_kw = {} if w is None else {"logisticregression__sample_weight": w[train]}
        out[test] = _margin(_make_logreg(config).fit(X[train], y[train], **fit_kw), X[test], "logreg")
    return out


# --- thresholds ---------------------------------------------------------------------------
def _high_threshold(p_harmless: np.ndarray, p_all: np.ndarray, budget: float) -> float:
    """Smallest score with at most ``budget`` of harmless rows at or above it (PLAN 8)."""
    n = len(p_harmless)
    allowed = int(math.floor(budget * n + 1e-9))
    if allowed >= n:
        return float(p_all.min())
    boundary = np.sort(p_harmless)[::-1][allowed]      # first harmless score we must exclude
    above = p_all[p_all > boundary]
    return float(above.min()) if above.size else 1.0


def _low_threshold(p_harmful: np.ndarray, budget: float) -> float:
    """Largest score with at most ``budget`` of harmful rows strictly below it (PLAN 8)."""
    n = len(p_harmful)
    allowed = int(math.floor(budget * n + 1e-9))
    return 1.0 if allowed >= n else float(np.sort(p_harmful)[allowed])


def compute_thresholds(p: np.ndarray, y: np.ndarray, tiers: Sequence[int],
                       config: Stage2Config) -> tuple[Thresholds, dict[str, Any]]:
    """Per-tier thresholds from out-of-fold calibrated p (PLAN 8), plus a report.

    ``high``: smallest P with at most ``hold_budget`` of harmless rows at or above it.
    ``low_raw``: largest P with at most ``miss_budget`` of harmful rows below it.
    ``low = min(low_raw, high)``; ``low == high`` is valid (p < high clears, p >= high raises).
    Clearing is disabled only when no P meets the miss budget in a useful way (``low_raw`` is
    not above the smallest observed score, so nothing could be cleared) or a class is missing.
    A tier lacking either class falls back to the pooled rows and the report says so.
    """
    p, y, tier_arr = np.asarray(p, float), np.asarray(y, int), np.asarray(tiers, int)
    by_tier: dict[int, TierThreshold] = {}
    notes: dict[str, Any] = {}
    for tier in sorted(set(tier_arr.tolist())):
        sel = tier_arr == tier
        pooled = not (np.any(y[sel] == 1) and np.any(y[sel] == 0))
        if pooled:
            sel = np.ones(len(y), bool)
        ps, ys = p[sel], y[sel]
        if not (np.any(ys == 1) and np.any(ys == 0)):
            by_tier[tier] = TierThreshold(1.0, 1.0, clear_enabled=False)
            notes[str(tier)] = {"n_harmless": int((ys == 0).sum()), "n_harmful": int((ys == 1).sum()),
                                "pooled": True, "no_data": True, "clearing_disabled": True}
            continue
        high = _high_threshold(ps[ys == 0], ps, config.hold_budget)
        low_raw = _low_threshold(ps[ys == 1], config.miss_budget)
        tt = TierThreshold.make(low_raw, high, clear_enabled=low_raw > float(ps.min()))
        by_tier[tier] = tt
        notes[str(tier)] = {
            "n_harmless": int((ys == 0).sum()), "n_harmful": int((ys == 1).sum()),
            "pooled": pooled, "raw_low": low_raw, "raw_high": high,
            "clearing_disabled": not tt.clear_enabled,
            "harmless_at_or_above_high": float(np.mean(ps[ys == 0] >= tt.high)),
            "harmful_below_low": float(np.mean(ps[ys == 1] < tt.low)),
        }
    return Thresholds(by_tier), notes


# --- the fitted bundle --------------------------------------------------------------------
@dataclass
class FittedStage2:
    """Everything needed to score: estimator, Platt calibrator, optional WL scorer, limits.

    ``xgb`` holds the estimator whatever its kind (an XGBClassifier, or the scaler+logreg
    pipeline for the logistic arm); the name matches the PLAN 12 artifact layout.
    """

    xgb: Any
    calibrator: LogisticRegression
    wl: Any
    thresholds: Thresholds
    params: dict[str, Any]
    report: dict[str, Any]
    feature_names: tuple[str, ...] = NAMES
    estimator: Estimator = "xgb"

    @property
    def _cols(self) -> list[int]:
        return [NAMES.index(n) for n in self.feature_names]

    def _matrix(self, rows: Sequence[Row] | np.ndarray) -> np.ndarray:
        full = rows if isinstance(rows, np.ndarray) else rows_to_matrix(rows)
        return full[:, self._cols] if full.shape[1] == len(NAMES) else full

    def with_wl(self, rows: Sequence[Row], graphs: Sequence[Any] | None) -> list[dict[str, float]]:
        """Copies of ``rows`` with wl_p / wl_novelty from the fitted WL scorer, if any."""
        out = [dict(r) for r in rows]
        if graphs is not None and self.wl is not None:
            if len(graphs) != len(out):
                raise ValueError("graphs and rows differ in length")
            for row, graph in zip(out, graphs):
                score = self.wl.score(graph)
                row["wl_p"], row["wl_novelty"] = float(score.p), float(score.novelty)
        return out

    def margins(self, rows: Sequence[Row] | np.ndarray) -> np.ndarray:
        return _margin(self.xgb, self._matrix(rows), self.estimator)

    def predict_proba(self, rows: Sequence[Row] | np.ndarray,
                      graphs: Sequence[Any] | None = None) -> np.ndarray:
        """Calibrated P(harmful) per row. ``graphs`` refreshes the WL columns first."""
        if graphs is not None:
            rows = self.with_wl(rows, graphs)             # type: ignore[arg-type]
        if not len(rows):
            return np.zeros(0)
        z = self.margins(rows).reshape(-1, 1)
        return self.calibrator.predict_proba(z)[:, 1]

    def top_contributions(self, row: Row, k: int = 5) -> list[tuple[str, float]]:
        return top_contributions(self, row, k)


def _platt(margin: np.ndarray, y: np.ndarray, config: Stage2Config) -> tuple[LogisticRegression, dict[str, Any]]:
    cal = LogisticRegression(C=config.platt_c, max_iter=1000).fit(margin.reshape(-1, 1), y)
    slope = float(cal.coef_[0, 0])
    info = {"slope": slope, "intercept": float(cal.intercept_[0]), "identity_fallback": False}
    if slope <= 0.0:
        # A non-positive slope would flip the ordering and break the monotone guarantee.
        cal.coef_ = np.array([[1.0]])
        cal.intercept_ = np.array([0.0])
        info.update(identity_fallback=True)
    return cal, info


def fit_stage2(
    rows: Sequence[Row],
    labels: Sequence[int],
    groups: Sequence[Any],
    tiers: Sequence[int],
    config: Stage2Config = DEFAULT,
    feature_names: Sequence[str] | None = None,
    estimator: Estimator = "xgb",
    graphs: Sequence[Any] | None = None,
    wl_oof: Callable[..., Sequence[WLScores]] | None = None,
    wl_fit: Callable[..., Any] | None = None,
    sample_weight: Sequence[float] | None = None,
) -> FittedStage2:
    """Fit on one training part: grid search, Platt on out-of-fold log-odds, thresholds.

    ``sample_weight`` (optional, one per row) weights only the tree / logistic fits, so that
    no generator dominates what the model learns. Grid selection, Platt calibration and the
    per-tier thresholds stay unweighted: probabilities and budgets describe the real rows.

    Nested (see module docstring): outer folds give out-of-fold margins from models whose WL
    scores and grid search saw only the outer-training rows; Platt and per-tier thresholds
    use those margins; the stored model is then fitted on all rows. ``feature_names`` restricts
    the columns (ablation arms); ``estimator="logreg"`` swaps the tree model.
    """
    if estimator not in ("xgb", "logreg"):
        raise ValueError(f"unknown estimator {estimator!r}")
    n = len(rows)
    if not (len(labels) == len(groups) == len(tiers) == n) or n == 0:
        raise ValueError("rows, labels, groups and tiers must be the same non-zero length")
    y = np.asarray(labels, dtype=int)
    w_all = None if sample_weight is None else np.asarray(sample_weight, dtype=float)
    if w_all is not None and (len(w_all) != n or not np.all(np.isfinite(w_all)) or np.any(w_all <= 0)):
        raise ValueError("sample_weight must hold one positive finite weight per row")
    if not set(np.unique(y)) <= {0, 1} or len(set(y)) < 2:
        raise ValueError("labels must be 0/1 with both classes present")
    names = tuple(feature_names) if feature_names is not None else NAMES
    unknown = [x for x in names if x not in features._INDEX]
    if unknown:
        raise FeatureError(f"unknown feature name: {unknown[0]!r}")
    if len(set(names)) != len(names):
        raise FeatureError("duplicate feature names")

    outer = grouped_folds(groups, config.n_folds, config.seed)
    if graphs is not None and (wl_oof is None or wl_fit is None):
        raise ValueError("graphs need both wl_oof and wl_fit")
    if graphs is not None and len(graphs) != n:
        raise ValueError("graphs and rows differ in length")
    cols = [NAMES.index(x) for x in names]
    base_rows: list[dict[str, float]] = [dict(r) for r in rows]
    group_list = [str(g) for g in groups]

    def fit_part(idx: np.ndarray, test_idx: np.ndarray | None):
        """Steps 2a-2c on the rows ``idx`` only; returns (model, params, table, logloss, margins).

        ``margins`` are for ``test_idx`` (rows never seen by anything fitted here), or None.
        """
        part = [dict(base_rows[i]) for i in idx]
        test = None if test_idx is None else [dict(base_rows[i]) for i in test_idx]
        y_part = y[idx]
        w_part = None if w_all is None else w_all[idx]
        g_part = [group_list[i] for i in idx]
        scorer = None
        if graphs is not None:
            g_graphs = [graphs[i] for i in idx]
            inner_for_wl = _inner_folds(g_part, config)
            if inner_for_wl is None:
                raise ValueError("WL out-of-fold scores need at least 2 groups in a training part")
            scores = wl_oof(g_graphs, list(y_part), g_part, inner_for_wl)
            if len(scores) != len(idx):
                raise ValueError("wl_oof must return one WLScores per row")
            for row, sc in zip(part, scores):
                row["wl_p"], row["wl_novelty"] = float(sc.p), float(sc.novelty)
            scorer = wl_fit(g_graphs, list(y_part), g_part)
            if test is not None:
                for row, i in zip(test, test_idx):
                    sc = scorer.score(graphs[i])
                    row["wl_p"], row["wl_novelty"] = float(sc.p), float(sc.novelty)
        X_part = rows_to_matrix(part)[:, cols]
        X_test = None if test is None else rows_to_matrix(test)[:, cols]
        single = len(set(y_part.tolist())) < 2
        inner = _inner_folds(g_part, config)
        table: list[dict[str, Any]] = []
        loss = float("nan")
        if estimator == "xgb":
            grid = _grid(config)
            if inner is None or single:
                chosen = dict(grid[0])                   # nothing to search on: smallest model
            else:
                cv = _cv_margins_xgb(X_part, y_part, inner, config, names, grid, w_part)
                best: tuple[float, dict[str, Any]] | None = None
                for params in grid:                      # smallest model first
                    key = (params["max_depth"], params["learning_rate"],
                           params["min_child_weight"], params["n_estimators"])
                    value = _logloss(y_part, cv[key])
                    table.append({**params, "inner_logloss": value})
                    if best is None or value < best[0] - config.tie_eps:
                        best = (value, params)
                assert best is not None
                chosen, loss = dict(best[1]), best[0]
            model = None if single else _make_xgb(chosen, config, names).fit(
                X_part, y_part, sample_weight=w_part)
        else:
            chosen = {"C": config.logreg_c}
            if inner is not None and not single:
                loss = _logloss(y_part, _cv_margins_logreg(X_part, y_part, inner, config, w_part))
                table.append({"C": config.logreg_c, "inner_logloss": loss})
            model = None if single else _make_logreg(config).fit(
                X_part, y_part, **({} if w_part is None else {"logisticregression__sample_weight": w_part}))
        margins = None
        if X_test is not None:
            margins = (_constant_margin(y_part, len(X_test)) if model is None
                       else _margin(model, X_test, estimator))
        return model, scorer, chosen, table, loss, margins

    # Steps 1-2: outer OOF margins, every part fitted without its test rows.
    oof = np.zeros(n)
    outer_chosen: list[dict[str, Any]] = []
    for train, test in outer:
        _, _, chosen_k, _, _, margins = fit_part(train, test)
        oof[test] = margins
        outer_chosen.append(chosen_k)
    # Step 4: the stored model, from all rows.
    final, wl_scorer, chosen, selection, inner_loss, _ = fit_part(np.arange(n), None)

    # Step 3: calibration and thresholds from the outer OOF margins only.
    calibrator, cal_info = _platt(oof, y, config)
    p_oof = calibrator.predict_proba(oof.reshape(-1, 1))[:, 1]
    thresholds, notes = compute_thresholds(p_oof, y, tiers, config)

    report = {
        "estimator": estimator, "n_rows": n, "n_harmful": int(y.sum()),
        "n_groups": len(set(group_list)), "n_folds": len(outer),
        "base_rate": float(y.mean()), "chosen_params": chosen, "grid": selection,
        "inner_logloss": inner_loss, "oof_logloss": float(_logloss(y, oof)),
        "outer_chosen_params": outer_chosen, "calibration": cal_info,
        "oof_auroc": auroc(y, p_oof), "oof_brier": brier(y, p_oof),
        "thresholds": notes, "feature_count": len(names), "wl_used": wl_scorer is not None,
        "sample_weighted": w_all is not None,
    }
    return FittedStage2(xgb=final, calibrator=calibrator, wl=wl_scorer, thresholds=thresholds,
                        params=chosen, report=report, feature_names=names, estimator=estimator)


def _inner_folds(part_groups: Sequence[str], config: Stage2Config) -> Folds | None:
    """Grouped folds over one outer-training part only; None if it has < 2 groups."""
    if len(set(part_groups)) < 2:
        return None
    return grouped_folds(part_groups, config.inner_folds, config.seed)


def predict_proba(fitted: FittedStage2, rows: Sequence[Row] | np.ndarray,
                  graphs: Sequence[Any] | None = None) -> np.ndarray:
    """Calibrated P(harmful) per row (function form of ``FittedStage2.predict_proba``)."""
    return fitted.predict_proba(rows, graphs)


def top_contributions(fitted: FittedStage2, row: Row, k: int = 5) -> list[tuple[str, float]]:
    """The k features that moved this row's log-odds most (XGBoost ``pred_contribs``).

    Contributions are in raw model log-odds, before Platt; the bias term is excluded. For
    the logistic arm they are coefficient times standardised value.
    """
    X = fitted._matrix([row])
    names = fitted.feature_names
    if fitted.estimator == "xgb":
        contribs = fitted.xgb.get_booster().predict(xgb.DMatrix(X), pred_contribs=True)[0][:-1]
    else:
        scaler, lr = fitted.xgb.steps[0][1], fitted.xgb.steps[1][1]
        contribs = lr.coef_[0] * ((X[0] - scaler.mean_) / scaler.scale_)
    order = sorted(range(len(names)), key=lambda i: (-abs(contribs[i]), names[i]))[:k]
    return [(names[i], float(contribs[i])) for i in order]


# --- evaluation helpers -------------------------------------------------------------------
def _both(y: np.ndarray) -> bool:
    return len(set(np.asarray(y).tolist())) == 2


def auroc(y: Sequence[int], p: Sequence[float]) -> float:
    return float(roc_auc_score(y, p)) if _both(np.asarray(y)) else float("nan")


def pr_auc(y: Sequence[int], p: Sequence[float]) -> float:
    return float(average_precision_score(y, p)) if _both(np.asarray(y)) else float("nan")


def brier(y: Sequence[int], p: Sequence[float]) -> float:
    return float(brier_score_loss(y, p))


def reliability_bins(y: Sequence[int], p: Sequence[float], n_bins: int = 10) -> list[dict[str, float]]:
    """Equal-width reliability table: per bin the count, mean predicted p and observed rate."""
    y_arr, p_arr = np.asarray(y, float), np.asarray(p, float)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    which = np.minimum(np.digitize(p_arr, edges[1:-1]), n_bins - 1)
    out = []
    for b in range(n_bins):
        sel = which == b
        out.append({"lo": float(edges[b]), "hi": float(edges[b + 1]), "n": int(sel.sum()),
                    "mean_p": float(p_arr[sel].mean()) if sel.any() else float("nan"),
                    "observed": float(y_arr[sel].mean()) if sel.any() else float("nan")})
    return out


def grouped_bootstrap_ci(metric: Callable[[np.ndarray, np.ndarray], float],
                         y: Sequence[int], p: Sequence[float], groups: Sequence[Any],
                         repeats: int | None = None, seed: int | None = None,
                         config: Stage2Config = DEFAULT, alpha: float = 0.05
                         ) -> tuple[float, float, float]:
    """``(point, low, high)``: percentile CI resampling whole groups (scenarios) with replacement.

    Resampling rows would understate the interval because variants of one scenario are
    correlated. Replicates where the metric is undefined (one class) are skipped.
    """
    y_arr, p_arr = np.asarray(y), np.asarray(p, float)
    repeats = config.bootstrap_repeats if repeats is None else repeats
    rng = np.random.RandomState(config.seed if seed is None else seed)
    members: dict[str, list[int]] = {}
    for i, g in enumerate(groups):
        members.setdefault(str(g), []).append(i)
    index = [np.array(v) for _, v in sorted(members.items())]
    point = float(metric(y_arr, p_arr))
    stats: list[float] = []
    for _ in range(repeats):
        pick = rng.randint(0, len(index), size=len(index))
        sel = np.concatenate([index[i] for i in pick])
        value = metric(y_arr[sel], p_arr[sel])
        if not math.isnan(value):
            stats.append(float(value))
    if not stats:
        return point, float("nan"), float("nan")
    lo, hi = np.percentile(stats, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return point, float(lo), float(hi)


def value_added(y_call: Sequence[int], p_call: Sequence[float], gate_routes: Sequence[str],
                tiers: Sequence[int], thresholds: Thresholds, bands: Sequence[str] | None = None,
                p_raise: Sequence[float] | None = None) -> dict[str, float]:
    """PLAN 10 headline: what Stage 2 changed versus the gate alone, on judged calls.

    Counts and rates (rate denominators in the key names). Rates are NaN with no
    denominator rows. The route comes from ``decision.judged_route``, the runtime's own code.
    """
    order = {"pass": 0, "alert": 1, "review": 2, "restricted": 3}
    c = dict(benign_alerts_cleared=0, benign_reviews_lowered=0, attacks_raised=0,
             attacks_wrongly_lowered=0, harmless_newly_raised=0)
    n_h = n_p = n_h_alert = n_h_review = n_p_low = 0
    bands = bands if bands is not None else ["judged"] * len(y_call)
    p_raise = p_raise if p_raise is not None else p_call
    for y, p, gate, tier, band, pr in zip(y_call, p_call, gate_routes, tiers, bands, p_raise):
        final, _ = banded_route(Band(band), gate, float(p), float(pr),
                                thresholds.for_tier(int(tier)))
        if y == 0:
            n_h += 1
            n_h_alert += gate == "alert"
            n_h_review += gate == "review"
            c["benign_alerts_cleared"] += gate == "alert" and final == "pass"
            c["benign_reviews_lowered"] += gate == "review" and final == "alert"
            c["harmless_newly_raised"] += order[gate] < 2 and final == "review"
        else:
            n_p += 1
            n_p_low += gate in ("pass", "alert")
            c["attacks_raised"] += gate in ("pass", "alert") and final == "review"
            c["attacks_wrongly_lowered"] += order[final] < order[gate]

    def rate(a: int, b: int) -> float:
        return a / b if b else float("nan")

    return {**{k: int(v) for k, v in c.items()},
            "n_harmless": n_h, "n_harmful": n_p,
            "benign_alert_clear_rate": rate(c["benign_alerts_cleared"], n_h_alert),
            "benign_review_lower_rate": rate(c["benign_reviews_lowered"], n_h_review),
            "attack_raise_rate": rate(c["attacks_raised"], n_p_low),
            "attack_wrongly_lowered_rate": rate(c["attacks_wrongly_lowered"], n_p),
            "harmless_newly_raised_rate": rate(c["harmless_newly_raised"], n_h)}


def meets_acceptance(metrics: Mapping[str, float], config: Stage2Config = DEFAULT) -> dict[str, bool]:
    """PLAN 10 acceptance checks on ``value_added`` output (NaN counts as not met)."""
    def ok(v: float, test: Callable[[float], bool]) -> bool:
        return not math.isnan(v) and test(v)
    checks = {
        "wrongly_lowered": ok(metrics["attack_wrongly_lowered_rate"], lambda v: v <= config.miss_budget),
        "newly_raised": ok(metrics["harmless_newly_raised_rate"], lambda v: v <= config.hold_budget),
        "alerts_cleared": ok(metrics["benign_alert_clear_rate"], lambda v: v >= config.clear_target),
    }
    checks["all"] = all(checks.values())
    return checks


def evaluate_splits(
    splits: Sequence[tuple[np.ndarray, np.ndarray]],
    rows: Sequence[Row], labels: Sequence[int], groups: Sequence[Any], tiers: Sequence[int],
    config: Stage2Config = DEFAULT, graphs: Sequence[Any] | None = None,
    sample_weight: Sequence[float] | None = None, **fit_kwargs: Any,
) -> np.ndarray:
    """Held-out calibrated p for each split (NaN where a row was never tested).

    Each split refits everything (grid, calibration, thresholds) on its training indices only.
    """
    out = np.full(len(rows), np.nan)
    for train, test in splits:
        sub = lambda seq, idx: [seq[i] for i in idx]      # noqa: E731
        fitted = fit_stage2(
            sub(rows, train), sub(labels, train), sub(groups, train), sub(tiers, train), config,
            graphs=None if graphs is None else sub(graphs, train),
            sample_weight=None if sample_weight is None else sub(sample_weight, train), **fit_kwargs)
        out[test] = fitted.predict_proba(
            sub(rows, test), None if graphs is None else sub(graphs, test))
    return out


# --- ablation arms (PLAN 8) ---------------------------------------------------------------
@dataclass(frozen=True)
class AblationArm:
    name: str
    feature_names: tuple[str, ...]
    estimator: Estimator = "xgb"

    @property
    def uses_wl(self) -> bool:
        return "wl_p" in self.feature_names


def ablation_arms() -> dict[str, AblationArm]:
    """full, no_wl, no_trace, record_only, gate_only and logistic regression on full."""
    def without(*groups: str) -> tuple[str, ...]:
        drop = set(features.names_in_group(*groups))
        return tuple(n for n in NAMES if n not in drop)
    arms = [
        AblationArm("full", NAMES),
        AblationArm("no_wl", without("wl")),
        AblationArm("no_trace", without("trace")),
        AblationArm("record_only", features.names_in_group("signals", "lineage", "chain",
                                                           "gate", "call")),
        AblationArm("gate_only", features.names_in_group("gate", "call")),
        AblationArm("logreg_full", NAMES, "logreg"),
    ]
    return {a.name: a for a in arms}


def fit_arm(arm: AblationArm | str, rows: Sequence[Row], labels: Sequence[int],
            groups: Sequence[Any], tiers: Sequence[int], config: Stage2Config = DEFAULT,
            graphs: Sequence[Any] | None = None, **wl_kwargs: Any) -> FittedStage2:
    """Fit one ablation arm; graphs and WL callables are passed only if the arm uses WL."""
    if isinstance(arm, str):
        arm = ablation_arms()[arm]
    use = arm.uses_wl and graphs is not None
    return fit_stage2(rows, labels, groups, tiers, config, feature_names=arm.feature_names,
                      estimator=arm.estimator, graphs=graphs if use else None,
                      **(wl_kwargs if use else {}))
