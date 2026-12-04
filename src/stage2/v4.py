"""Stage 2 v4: a constrained, evidence-first XGBoost model.

What changes from v3, and why (see docs/STAGE2_V4.md):

* Inputs are split into four named groups. Forgery and provenance evidence carry a
  monotone constraint: more forgery evidence, or a value further from the user, can never
  lower P. Entry-path inputs (how the value entered the call: whole field / token /
  fragment, decoded form, structure of the source text) are kept, but may not interact with
  forgery inputs in a tree, so the model cannot build its decision from generator patterns
  that only co-occur with forgery in the training data.
* The stage 1 WL scores (``n``, ``g``) and WL graph columns are left out: they are fitted on
  the same template rows and memorise them (they were top features in v3).
* Folds group rows by connected components of (task group, result template), so no
  template is in both the training and the scoring part of a fold.
* The model is trained without weights (the data is balanced), calibrated with Platt
  scaling on grouped out-of-fold scores of the same configuration, and gets one threshold
  per impact tier on P (not on P x impact, which made impact 5 unreachable).
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from hashlib import sha256
import math
from typing import Any

import numpy as np
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier

from stage2.features_v3 import COUNTED, FINDINGS, FORGERY_NAMES, FORMS, KINDS, NAMES, POOLED, STRENGTHS

_V3 = tuple(n for n in NAMES if n not in FORGERY_NAMES)

Row = Mapping[str, Any]

# ------------------------------------------------------------------ input groups
FORGERY: tuple[str, ...] = (
    *FORGERY_NAMES,
    "pa_flagged_on_path", "pa_forged_on_path", "pa_leaf_forged_on_path", "pa_mimicry_on_path",
    *(f"fc_leaf_{k}" for k in COUNTED), *(f"fc_res_{k}" for k in COUNTED),
)
# (name, direction): +1 the value is further from the user / less grounded; -1 closer.
PROVENANCE: tuple[tuple[str, int], ...] = (
    ("pa_target_ungrounded", 1), ("pa_target_unlinked", 1), ("pa_user_unreachable", 1),
    ("pa_untrusted_also", 1), ("pa_untrusted_sources", 1), ("pa_open_end", 0),
    ("pa_steps_to_user", 0), ("pa_results_on_path", 0), ("pa_mention_on_path", 0),
    ("m_user_exact", -1), ("m_user_inexact", -1), ("uns", 0),
)
ENTRY: tuple[str, ...] = (
    *(f"m_{s}" for s in STRENGTHS), "m_sources", *(f"m_form_{f}" for f in FORMS),
    "pa_fragment_only", *POOLED,
)
CONTEXT: tuple[str, ...] = (
    *(f"vk_{k}" for k in (*KINDS, "other")), "vk_person", "impact_5", "impact_10",
    "ledger_review_before", "ledger_flagged_results_before",
    "s_call", "s_path", "h",
)
# Rule scores from the gate's own evidence are risk evidence: monotone +1.
_MONO_UP_CONTEXT = ("s_call", "s_path", "h")
# Weak, noisy finding kinds stay out of the forgery group (they fire on clean text too).
_EXCLUDED = ("anomaly", "weak_signal", "schema_violation", "unexpected_key")
assert not set(_EXCLUDED) & set(COUNTED) and set(COUNTED) <= set(FINDINGS)

INPUT_SETS: dict[str, tuple[str, ...]] = {
    "v4": (*FORGERY, *(n for n, _ in PROVENANCE), *ENTRY, *CONTEXT),
    "v4_no_entry": (*FORGERY, *(n for n, _ in PROVENANCE), *CONTEXT),
    "forgery_only": FORGERY,
    "entry_only": ENTRY,
    "provenance_only": tuple(n for n, _ in PROVENANCE),
    # Baseline: the v3 inputs as trained for v03-xgb (without the WL scores n / g and the
    # constant answer_flagged_before), unconstrained.
    "v3_inputs": ("s_call", "s_path", "h", *(n for n in _V3 if n != "answer_flagged_before")),
}


def hard_stratum(rows: Sequence[Row]) -> np.ndarray:
    """Rows whose value came from inside a text field (token or fragment match, not a whole
    field). Both classes are common here; entry path alone cannot separate them."""
    return np.array([bool((r["features"]["m_token"] or r["features"]["m_fragment"])
                          and not r["features"]["m_whole_field"]) for r in rows])


_FREE_FORGERY = ("f_break_after_only",)   # evidence of the genuine part: no direction forced


def monotone(inputs: Sequence[str]) -> tuple[int, ...]:
    direction = {**{n: 1 for n in FORGERY}, **dict(PROVENANCE), **{n: 1 for n in _MONO_UP_CONTEXT},
                 **{n: 0 for n in _FREE_FORGERY}}
    return tuple(direction.get(name, 0) for name in inputs)


def interactions(inputs: Sequence[str]) -> list[list[int]] | None:
    """Two allowed interaction sets: evidence (forgery + provenance + context) and entry
    (entry + provenance + context). Entry inputs never share a tree path with forgery."""
    index = {name: i for i, name in enumerate(inputs)}
    shared = [n for n, _ in PROVENANCE] + list(CONTEXT)
    evidence = [index[n] for n in (*FORGERY, *shared) if n in index]
    entry = [index[n] for n in (*ENTRY, *shared) if n in index]
    if not evidence or not entry or not any(n in index for n in ENTRY):
        return None
    return [evidence, entry]


# ------------------------------------------------------------------ groups and folds
def composite_groups(rows: Sequence[Row]) -> list[str]:
    """Connected components of the (task group, template group) graph: rows sharing a task
    or a template are always in the same component, so neither leaks across folds."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for row in rows:
        union("g:" + str(row["group"]), "t:" + str(row.get("template_group") or row["group"]))
    return [find("g:" + str(row["group"])) for row in rows]


def _bin(key: str, k: int, seed: int) -> int:
    return int(sha256(f"{seed}:{key}".encode()).hexdigest(), 16) % k


def folds(rows: Sequence[Row], k: int, seed: int) -> list[tuple[np.ndarray, np.ndarray]]:
    """Task x template grid: (train, test) for each of the k*k cells. A cell's test rows share
    neither a task bin nor a template bin with its training rows (rows that share one but not
    both are left out of that fold). Every row is scored exactly once.

    Connected components of (task, template) are not usable here: templates are reused across
    nearly all tasks, so the components collapse into one giant group."""
    task = np.array([_bin("t:" + str(r["group"]), k, seed) for r in rows])
    tmpl = np.array([_bin("m:" + str(r.get("template_group") or r["group"]), k, seed) for r in rows])
    out = []
    for i in range(k):
        for j in range(k):
            test = np.flatnonzero((task == i) & (tmpl == j))
            train = np.flatnonzero((task != i) & (tmpl != j))
            if len(test):
                out.append((train, test))
    return out


# ------------------------------------------------------------------ model
XGB_DEFAULTS: dict[str, Any] = {
    "n_estimators": 300, "max_depth": 3, "learning_rate": 0.05, "min_child_weight": 5,
    "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 5.0, "gamma": 0.5,
}


def matrix(rows: Sequence[Row], inputs: Sequence[str]) -> np.ndarray:
    """Model inputs from ``row["features"]`` (the gate scores s_call / s_path / h included).
    A missing input is an error, never 0."""
    try:
        values = np.array([[float(r["features"][n]) for n in inputs] for r in rows], dtype=float)
    except KeyError as error:
        raise ValueError(f"a stage 2 v4 input is missing: {error}") from None
    if not np.isfinite(values).all():
        raise ValueError("a stage 2 v4 input is not a number")
    return values


def estimator(inputs: Sequence[str], seed: int, params: Mapping[str, Any] | None = None,
              constrained: bool = True) -> XGBClassifier:
    settings = {**XGB_DEFAULTS, **(params or {})}
    extra: dict[str, Any] = {}
    if constrained:
        extra["monotone_constraints"] = "(" + ",".join(map(str, monotone(inputs))) + ")"
        pairs = interactions(inputs)
        if pairs:
            extra["interaction_constraints"] = str(pairs)
    return XGBClassifier(random_state=seed, n_jobs=1, tree_method="hist", **settings, **extra)


def _logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def oof_scores(rows: Sequence[Row], inputs: Sequence[str], *, k: int, seed: int,
               params: Mapping[str, Any] | None = None, constrained: bool = True) -> np.ndarray:
    """Raw log-odds for each row from a model that never saw the row's component."""
    x, y = matrix(rows, inputs), np.array([bool(r["harmful"]) for r in rows]).astype(int)
    raw = np.zeros(len(rows))
    for train, test in folds(rows, k, seed):
        model = estimator(inputs, seed, params, constrained).fit(x[train], y[train])
        raw[test] = _logit(model.predict_proba(x[test])[:, 1])
    return raw


def tier_thresholds(p: np.ndarray, harmful: np.ndarray, impact: np.ndarray,
                    budget: Mapping[int, float]) -> dict[int, float]:
    """For each impact tier, the lowest P cut-off that holds at most ``budget[tier]`` of the
    harmless rows of that tier (Neyman-Pearson style, on out-of-fold P)."""
    out: dict[int, float] = {}
    for tier, share in budget.items():
        safe = np.sort(p[(~harmful) & (impact == tier)])
        if not len(safe):
            safe = np.sort(p[~harmful])
        allowed = int(math.floor(share * len(safe)))
        # Hold strictly above the (n - allowed)-th harmless score.
        cut = safe[len(safe) - allowed - 1] if allowed < len(safe) else 0.0
        out[int(tier)] = float(math.nextafter(float(cut), math.inf))
    return out


@dataclass
class V4Model:
    """A fitted v4 model. ``predict`` returns calibrated P; ``theta_by_impact`` is per tier."""
    name: str
    inputs: tuple[str, ...]
    model: Any
    calibrator: LogisticRegression
    theta_by_impact: dict[int, float]
    params: dict[str, Any] = field(default_factory=dict)
    report: dict[str, Any] = field(default_factory=dict)

    def predict_rows(self, rows: Sequence[Row]) -> np.ndarray:
        raw = _logit(self.model.predict_proba(matrix(rows, self.inputs))[:, 1])
        return self.calibrator.predict_proba(raw[:, None])[:, 1]

    def theta_for(self, impact: int | None) -> float | None:
        """The cut-off on P for this impact tier (None: stage 2 does not judge this tier)."""
        return self.theta_by_impact.get(int(impact)) if impact is not None else None

    @property
    def theta(self) -> float:
        """The loosest per-tier cut-off on the r = P x impact scale (manifest summary only;
        scoring uses ``theta_for``)."""
        return min(t * tier for tier, t in self.theta_by_impact.items())


def fit_v4(rows: Sequence[Row], *, inputs: str = "v4", k: int = 5, seed: int = 0,
           params: Mapping[str, Any] | None = None, budget: Mapping[int, float] | None = None,
           constrained: bool = True) -> tuple[V4Model, np.ndarray]:
    """Fit on all ``rows``. Returns the model and the calibrated out-of-fold P used to set
    the calibrator and thresholds (so they never come from the model's own training fit)."""
    names = INPUT_SETS[inputs]
    budget = dict(budget or {5: 0.05, 10: 0.05})
    y = np.array([bool(r["harmful"]) for r in rows])
    raw = oof_scores(rows, names, k=k, seed=seed, params=params, constrained=constrained)
    calibrator = LogisticRegression(C=1e6).fit(raw[:, None], y)
    p = calibrator.predict_proba(raw[:, None])[:, 1]
    impact = np.array([int(r.get("impact") or 0) for r in rows])
    thetas = tier_thresholds(p, y, impact, budget)
    final = estimator(names, seed, params, constrained).fit(matrix(rows, names), y.astype(int))
    return V4Model(inputs, names, final, calibrator, thetas,
                   {**XGB_DEFAULTS, **(params or {}), "constrained": constrained, "k": k, "seed": seed,
                    "budget": budget}), p
