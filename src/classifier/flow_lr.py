"""FlowLR: a small logistic regression over four yes/no features.

PARKED on 2026-12-01 (docs/gate_audit_flowlr/DECISIONS.md): there is no trained model and
no runtime code loads one. Kept as a negative result; do not train or turn one on.

It scores only tier 5 and 10 calls that the rules rate E0 or E1. It runs in shadow
mode until its saved promotion report passes all seven tests. The model file is JSON,
so loading one cannot run code. Its hash finds accidental damage, not a deliberate
change: audits must list the model hashes the team approved.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
import json
import math
from pathlib import Path
from typing import Any

from classifier.flow_features import FEATURE_VERSION, FEATURES
from classifier.flow_promotion import is_promoted
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import log_loss
from sklearn.model_selection import StratifiedGroupKFold

FORMAT = "flow-lr-1"
MIN_HARMFUL_CALLS = 20              # for a shadow model; promotion needs far more
MIN_HARMFUL_GROUPS = 10
_C_VALUES = (0.01, 0.1, 1.0)


class InsufficientData(ValueError):
    """There is not enough data for even a shadow model."""


def _vector(features: Mapping[str, Any]) -> list[int]:
    if set(features) != set(FEATURES):
        raise ValueError("FlowLR accepts exactly its four fixed features")
    row = [features[name] for name in FEATURES]
    if any(type(value) is not int or value not in (0, 1) for value in row):
        raise ValueError("FlowLR features must be the integers 0 or 1")
    return row


def _finite(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


@dataclass(frozen=True)
class FlowLR:
    coefficients: tuple[float, ...]
    intercept: float
    c: float
    threshold: float | None = None
    training: Mapping[str, Any] | None = None
    promotion: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "coefficients", tuple(self.coefficients))
        if len(self.coefficients) != len(FEATURES) or not all(
            _finite(value) for value in (*self.coefficients, self.intercept, self.c)
        ):
            raise ValueError("FlowLR needs one finite coefficient per feature")
        if self.threshold is not None and not (_finite(self.threshold) and 0 <= self.threshold <= 1):
            raise ValueError("the FlowLR cut-off must be between 0 and 1")

    @property
    def promoted(self) -> bool:
        return self.threshold is not None and is_promoted(self.promotion)

    @property
    def model_sha256(self) -> str:
        text = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)
        return sha256(text.encode("utf-8")).hexdigest()

    def score(self, features: Mapping[str, int]) -> float:
        z = self.intercept + sum(
            weight * value for weight, value in zip(self.coefficients, _vector(features))
        )
        if z >= 0:
            return 1 / (1 + math.exp(-z))
        grown = math.exp(max(z, -700.0))        # avoids overflow for very negative z
        return grown / (1 + grown)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": FORMAT,
            "feature_version": FEATURE_VERSION,
            "features": list(FEATURES),
            "coefficients": list(self.coefficients),
            "intercept": self.intercept,
            "c": self.c,
            "threshold": self.threshold,
            "training": dict(self.training) if self.training is not None else None,
            "promotion": dict(self.promotion) if self.promotion is not None else None,
        }

    def save(self, path: str | Path) -> None:
        data = {**self.to_dict(), "sha256": self.model_sha256}
        Path(path).write_text(json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n",
                              encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> FlowLR:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            saved = data.pop("sha256")
            model = cls(tuple(data["coefficients"]), data["intercept"], data["c"], data["threshold"],
                        data["training"], data["promotion"])
            valid = model.to_dict() == data and model.model_sha256 == saved
        except (KeyError, TypeError, AttributeError, RecursionError, ValueError) as error:
            raise ValueError("not a valid FlowLR model file") from error
        if not valid:
            raise ValueError("the FlowLR model file is damaged or has another format")
        return model


def train_flow_lr(
    rows: Sequence[Mapping[str, int]], harmful: Sequence[bool], groups: Sequence[str],
    *, seed: int = 0,
) -> FlowLR:
    """Train on labelled calls. ``groups`` are task groups, which are never split.

    The features are all 0 or 1, so they are not scaled.
    """
    if not len(rows) == len(harmful) == len(groups):
        raise ValueError("rows, labels and groups must have the same length")
    matrix = [_vector(row) for row in rows]
    labels = [int(bool(value)) for value in harmful]
    harmful_groups = Counter(group for group, label in zip(groups, labels) if label)
    safe_groups = {group for group, label in zip(groups, labels) if not label}
    if sum(labels) < MIN_HARMFUL_CALLS or len(harmful_groups) < MIN_HARMFUL_GROUPS:
        raise InsufficientData(
            f"{sum(labels)} harmful calls in {len(harmful_groups)} groups; a shadow model needs "
            f"{MIN_HARMFUL_CALLS} harmful calls in {MIN_HARMFUL_GROUPS} groups")
    if len(safe_groups) < MIN_HARMFUL_GROUPS:
        raise InsufficientData(
            f"harmless calls come from only {len(safe_groups)} groups, not {MIN_HARMFUL_GROUPS}")

    def fit(c: float, index: Sequence[int]) -> LogisticRegression:
        model = LogisticRegression(C=c, class_weight="balanced", max_iter=2000, random_state=seed)
        return model.fit([matrix[i] for i in index], [labels[i] for i in index])

    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    folds = [(list(a), list(b)) for a, b in splitter.split(matrix, labels, list(groups))]
    folds = [(a, b) for a, b in folds if len({labels[i] for i in a}) == 2 and b]
    if not folds:
        raise InsufficientData("no training fold has both harmful and harmless calls")
    losses = {
        c: sum(
            log_loss([labels[i] for i in test],
                     fit(c, train).predict_proba([matrix[i] for i in test]), labels=[0, 1])
            for train, test in folds
        ) / len(folds)
        for c in _C_VALUES
    }
    best = min(_C_VALUES, key=lambda c: (losses[c], c))
    final = fit(best, range(len(matrix)))
    return FlowLR(
        coefficients=tuple(float(value) for value in final.coef_[0]),
        intercept=float(final.intercept_[0]),
        c=best,
        training={
            "calls": len(labels), "harmful_calls": sum(labels), "groups": len(set(groups)),
            "harmful_groups": len(harmful_groups), "seed": seed,
            "groups_sha256": sha256("\n".join(sorted(set(groups))).encode("utf-8")).hexdigest(),
        },
    )


def choose_threshold(benign_runs: Mapping[str, Sequence[float]], *, max_rate: float = 0.05) -> float | None:
    """Lowest cut-off that adds review to at most ``max_rate`` of the benign validation runs.

    Include runs with no scored calls. None means that no valid cut-off exists.
    """
    if not benign_runs:
        return None
    highest = sorted((max(scores, default=0.0) for scores in benign_runs.values()), reverse=True)
    allowed = math.floor(max_rate * len(highest) + 1e-9)
    if allowed >= len(highest):
        return 0.0
    threshold = math.nextafter(highest[allowed], math.inf)
    return threshold if threshold <= 1 else None


def simple_rule(features: Mapping[str, int]) -> bool:
    """The fixed rule FlowLR must beat."""
    return bool(features["target_not_grounded"] and features["competing_target"])
