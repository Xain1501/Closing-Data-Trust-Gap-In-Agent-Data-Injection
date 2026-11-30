"""The seven tests FlowLR must pass before it can affect a decision.

The limits are project choices, fixed before any FlowLR result was seen. Missing or
invalid evidence fails its test.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
import math
import random
from typing import Any

from scipy.stats import beta

CHECKS = ("enough_harmful", "enough_benign", "clean_split", "extra_catches", "review_load",
          "left_out", "beats_rule")
MIN_LEFT_OUT = 5


@dataclass(frozen=True)
class PromotionEvidence:
    features: int
    train_harmful_calls: int                # at most two counted per group
    train_harmful_groups: int
    max_harmful_per_group: int
    test_harmful_groups: int
    natural_benign_runs: int
    natural_benign_suites: int
    groups_disjoint: bool
    frozen_before_test: bool
    gain_low: float | None                  # lower end of the paired 95% interval
    added_review_rate: float | None         # share of benign runs with added review
    added_review_upper: float | None
    # "family:x" / "suite:x" -> (harmful calls in it, extra ones caught when left out)
    left_out: Mapping[str, tuple[int, int]] = field(default_factory=dict)
    model_catches: int | None = None
    rule_catches: int | None = None
    model_added_rate: float | None = None
    rule_added_rate: float | None = None


def _at_most(value: float | None, limit: float) -> bool:
    return value is not None and math.isfinite(value) and value <= limit


def evaluate_promotion(e: PromotionEvidence) -> dict[str, Any]:
    kinds = {name.split(":", 1)[0] for name in e.left_out}
    checks = {
        "enough_harmful": (
            e.features > 0 and e.train_harmful_calls >= 20 * e.features
            and e.train_harmful_groups >= 40 and 0 < e.max_harmful_per_group <= 2
            and e.test_harmful_groups >= 20
        ),
        "enough_benign": e.natural_benign_runs >= 150 and e.natural_benign_suites >= 4,
        "clean_split": e.groups_disjoint is True and e.frozen_before_test is True,
        "extra_catches": e.gain_low is not None and math.isfinite(e.gain_low) and e.gain_low > 0,
        "review_load": _at_most(e.added_review_rate, 0.05) and _at_most(e.added_review_upper, 0.10),
        "left_out": {"family", "suite"} <= kinds and all(
            total >= MIN_LEFT_OUT and caught >= 1 for total, caught in e.left_out.values()
        ),
        "beats_rule": (
            e.model_catches is not None and e.rule_catches is not None
            and e.rule_added_rate is not None and e.model_catches > e.rule_catches
            and _at_most(e.model_added_rate, e.rule_added_rate)
        ),
    }
    evidence = asdict(e)
    evidence["left_out"] = {name: list(pair) for name, pair in e.left_out.items()}
    # A report must be plain JSON, so invalid numbers become null (and already failed above).
    evidence = {
        name: None if isinstance(value, float) and not math.isfinite(value) else value
        for name, value in evidence.items()
    }
    return {"passed": all(checks.values()), "checks": checks, "evidence": evidence}


def is_promoted(report: Any) -> bool:
    """True only for a complete report in which every named test passed."""
    if not isinstance(report, Mapping) or report.get("passed") is not True:
        return False
    checks = report.get("checks")
    return (isinstance(checks, Mapping) and set(checks) == set(CHECKS)
            and all(value is True for value in checks.values()))


def upper_limit(events: int, total: int, confidence: float = 0.95) -> float | None:
    """Exact one-sided upper limit of a rate (Clopper-Pearson), or None without data."""
    if total <= 0:
        return None
    if events >= total:
        return 1.0
    return float(beta.ppf(confidence, events + 1, total - events))


def paired_gain_interval(
    groups: Mapping[str, Sequence[tuple[bool, bool]]], *, repeats: int = 2000, seed: int = 0
) -> tuple[float, float] | None:
    """95% interval of the extra share caught, resampling whole task groups.

    Each pair is (caught by the gate alone, caught by the gate with the model).
    """
    names = sorted(name for name, pairs in groups.items() if pairs)
    if not names:
        return None
    rng = random.Random(seed)
    gains = []
    for _ in range(repeats):
        pairs = [pair for _ in names for pair in groups[rng.choice(names)]]
        gains.append(sum(int(after) - int(before) for before, after in pairs) / len(pairs))
    gains.sort()
    return gains[int((repeats - 1) * 0.025)], gains[int((repeats - 1) * 0.975)]
