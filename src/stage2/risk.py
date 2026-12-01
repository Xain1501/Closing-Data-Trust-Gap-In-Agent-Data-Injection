"""Stage 2's risk score for a person: ``R = P x I`` (prototype, not in the live gate).

    review = the rules require it OR (stage 2 approved AND I >= 5 AND R >= theta)

Stage 2 can add a review. It cannot cancel one or remove Allow: only the rules'
``restricted`` route does that. A missing P gives no R; it is never treated as 0. Until
stage 2 is approved, its scores are logged but people do not see them.

Impact is a rating the project chose, so R ranks risk. It does not measure harm.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import math
from typing import Any

from clone.review import options_for
from pipeline.gate_policy import IMPACT_TIERS


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


def risk_score(p: Any, impact: Any) -> float | None:
    if type(impact) is not int or impact not in IMPACT_TIERS:
        raise ValueError("impact must be 1, 5 or 10")
    chance = _number(p)
    return chance * impact if chance is not None and 0.0 <= chance <= 1.0 else None


@dataclass(frozen=True)
class RiskView:
    rule_route: str
    impact: int
    p: float | None
    r: float | None
    theta: float | None
    status: str                         # not available, shadow or approved
    review: bool
    required_by_rules: bool
    options: tuple[str, ...]
    scores: Mapping[str, float]
    trace: tuple[str, ...]

    def shown(self) -> dict[str, Any]:
        """For the reviewer. Unapproved scores could mislead, so they are left out."""
        stage_2: Any = "not available"
        if self.status == "approved":
            stage_2 = {"p": self.p, "r": self.r, "scores": dict(self.scores)}
        return {"impact": self.impact, "trace": list(self.trace), "stage_2": stage_2}

    def logged(self) -> dict[str, Any]:
        return {"rule_route": self.rule_route, "impact": self.impact, "p": self.p, "r": self.r,
                "theta": self.theta, "status": self.status, "review": self.review,
                "required_by_rules": self.required_by_rules, "scores": dict(self.scores)}


def combine(rule_route: str, p: Any, impact: int, *, theta: float | None, approved: bool,
            scores: Mapping[str, float] | None = None, trace: Sequence[str] = ()) -> RiskView:
    rule_options = options_for(rule_route)              # an unknown route is an error
    r, cut_off = risk_score(p, impact), _number(theta)
    if r is None:
        status = "not available"
    else:
        status = "approved" if approved is True else "shadow"
    added = (status == "approved" and impact >= 5 and cut_off is not None
             and r is not None and r >= cut_off - 1e-12)
    options = rule_options or (options_for("review") if added else ())
    return RiskView(
        rule_route, impact, None if r is None else float(p), None if r is None else round(r, 12),
        cut_off, status, bool(options), bool(rule_options), options, dict(scores or {}), tuple(trace))
