"""The Stage 2 decision: bands, rowable arguments and the judged route. Pure functions only.

Reads:  a CallView (the gate's facts), per-argument probabilities and per-tier thresholds.
Used by: the runtime judge (applies the result), model.py (value-added metrics reuse
         ``judged_route``), audit.py (the verifier recomputes the route from stored numbers).
Must never: read raw values, load a model, touch global state, return ``restricted`` unless
            the gate already did, lower a route by more than one step, change a gate hold, or
            lower in the fixed_pass band (PLAN 6.1-6.4). Every failure keeps the gate's route.

Why one module for this: training evaluation, runtime and the audit verifier must reach the
same route from the same numbers, so they all call the functions below.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
import math
from typing import Any

from .contract import ROUTE_ORDER, ArgumentView, CallView

# Reason codes (PLAN 6.3, 6.4).
REASON_RISK = "stage2_risk"
REASON_CLEAR = "stage2_clear"
REASON_LOWER = "stage2_lower"
REASON_KEEP = "stage2_keep"
REASON_UNAVAILABLE = "stage2_unavailable"
REASON_ERROR = "stage2_error"
REASON_POLICY_MISMATCH = "stage2_policy_mismatch"
FAILURE_CODES = frozenset({REASON_UNAVAILABLE, REASON_ERROR, REASON_POLICY_MISMATCH})
REASON_CODES = frozenset({REASON_RISK, REASON_CLEAR, REASON_LOWER, REASON_KEEP}) | FAILURE_CODES

STATUS_DECIDED = "decided"
STATUS_SKIPPED = "skipped"
STATUS_ERROR = "error"

_HOLD_RULES = frozenset({"R1", "R2", "R3"})
_RANK = {route: i for i, route in enumerate(ROUTE_ORDER)}


class DecisionError(ValueError):
    """Inputs to ``decide`` are unusable (missing p, bad threshold). Caller fails closed."""


class Band(str, Enum):
    """How much freedom the gate leaves Stage 2 (PLAN 6.1). Every band is scored."""

    FIXED_HOLD = "fixed_hold"
    FIXED_PASS = "fixed_pass"
    JUDGED = "judged"


# --- thresholds ---------------------------------------------------------------------------
@dataclass(frozen=True)
class TierThreshold:
    """``low`` / ``high`` for one tier; ``clear_enabled`` says whether clearing is allowed.

    Routes (``judged_route``): ``p >= high`` raises; ``low <= p < high`` keeps the gate route;
    ``p < low`` clears (only when ``clear_enabled``). ``low == high`` is valid (a well-separated
    model): everything below ``high`` clears, everything at or above raises, no middle band.
    Clearing is disabled when no score satisfies the miss budget, or a class is missing.
    """

    low: float
    high: float
    clear_enabled: bool = True

    def __post_init__(self) -> None:
        for name in ("low", "high"):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or not math.isfinite(value)                     or not 0.0 <= value <= 1.0:
                raise DecisionError(f"{name} must be a finite number in [0, 1], got {value!r}")
        if self.low > self.high:
            raise DecisionError("low must not exceed high; use TierThreshold.make")
        if self.clear_enabled and self.low <= 0.0:
            raise DecisionError("clearing needs low > 0 (nothing lies below it)")

    @classmethod
    def make(cls, low: float, high: float, clear_enabled: bool = True) -> "TierThreshold":
        """Build from raw values: ``low`` is capped at ``high``; clearing needs ``low > 0``."""
        low = min(low, high)
        return cls(low=low, high=high, clear_enabled=clear_enabled and low > 0.0)

    def to_dict(self) -> dict[str, Any]:
        return {"low": self.low, "high": self.high, "clear_enabled": self.clear_enabled}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TierThreshold":
        return cls(float(data["low"]), float(data["high"]), bool(data.get("clear_enabled", True)))


@dataclass(frozen=True)
class Thresholds:
    """Per-tier thresholds (tier 5 and 10 are the judged tiers)."""

    by_tier: Mapping[int, TierThreshold] = field(default_factory=dict)

    def for_tier(self, tier: int) -> TierThreshold:
        try:
            return self.by_tier[tier]
        except KeyError:
            raise DecisionError(f"no thresholds for tier {tier}") from None

    def to_dict(self) -> dict[str, dict[str, Any]]:
        return {str(t): tt.to_dict() for t, tt in sorted(self.by_tier.items())}

    @classmethod
    def from_dict(cls, data: Mapping[str, Mapping[str, Any]]) -> "Thresholds":
        return cls({int(t): TierThreshold.from_dict(v) for t, v in data.items()})


# --- decision record ----------------------------------------------------------------------
@dataclass(frozen=True)
class Decision:
    """Everything the audit needs about one call's Stage 2 outcome."""

    band: Band
    gate_route: str
    final_route: str
    reason_code: str
    reason_level: int
    p_call: float | None
    thresholds: TierThreshold | None
    tier: int
    status: str
    p_by_argument: Mapping[str, float] = field(default_factory=dict)

    @property
    def changed(self) -> bool:
        return self.final_route != self.gate_route


# --- 6.1 / 6.2 ----------------------------------------------------------------------------
def band_for(call: CallView) -> Band:
    """Classify a call by the gate's own facts (PLAN 6.1). Order matters: hold wins.

    A call-level level of 3 also holds even if no single argument carries it: the gate has
    already decided the call is a hold, and Stage 2 must not reopen it.
    """
    if (call.level == 3 or "C1" in call.call_rules_fired
            or any(a.level == 3 or (a.rules_fired & _HOLD_RULES) for a in call.arguments)):
        return Band.FIXED_HOLD
    if call.tier == 1 or (call.level == 0 and "M1" not in call.call_rules_fired):
        return Band.FIXED_PASS
    return Band.JUDGED


def rowable_arguments(call: CallView) -> tuple[ArgumentView, ...]:
    """Arguments that get a feature row (PLAN 6.2): all of them, in every band, except a
    content argument with no parts (agent-written prose, NOT_APPLICABLE)."""
    return tuple(a for a in call.arguments
                 if not (not a.authority and a.lineage_status == "NOT_APPLICABLE"))


def single_weak_only(call: CallView, argument: ArgumentView) -> bool:
    """True when the only evidence on the argument is one weak signal. Such an argument can
    never raise a route by itself (the gate's own rule for one weak signal)."""
    codes = {d.code for d in argument.detected}
    return (len(codes) == 1 and all(d.cls == "weak" for d in argument.detected)
            and not any(h.strong for h in argument.chain)
            and not call.call_finding and not call.call_rules_fired & {"C1", "C2"})


# --- 6.3 ----------------------------------------------------------------------------------
def judged_route(gate_route: str, p: float, tt: TierThreshold) -> tuple[str, str]:
    """Route and reason code for one judged call. Shared by runtime, audit and evaluation.

    Never restricted (a restricted gate route is kept as is), at most one step down, never
    below pass. Raising only ever goes to review.
    """
    if gate_route == "restricted":
        return gate_route, REASON_KEEP
    if p >= tt.high:
        # review stays review; pass/alert go up to review.
        return "review", REASON_RISK
    if tt.clear_enabled and p < tt.low:
        if gate_route == "alert":
            return "pass", REASON_CLEAR
        if gate_route == "review":
            return "alert", REASON_LOWER
    return gate_route, REASON_KEEP


def banded_route(band: Band, gate_route: str, p_call: float, p_raise: float,
                 tt: TierThreshold) -> tuple[str, str]:
    """``judged_route`` inside the band's limits. ``p_raise`` is the highest p among the
    arguments allowed to raise (``single_weak_only`` ones are not)."""
    if band is Band.FIXED_HOLD:                     # scored and recorded, never changed
        return gate_route, REASON_KEEP
    route, code = judged_route(gate_route, p_call, tt)
    if code == REASON_RISK and route != gate_route and p_raise < tt.high:
        return gate_route, REASON_KEEP
    if band is Band.FIXED_PASS and code != REASON_RISK:
        return gate_route, REASON_KEEP              # raise only
    return route, code


_REASON_LEVEL = {REASON_RISK: 2, REASON_CLEAR: 0, REASON_LOWER: 1}


def decide(call: CallView, p_by_argument: Mapping[str, float], thresholds: Thresholds) -> Decision:
    """Pure: ``(call_view, p per argument path, thresholds) -> Decision`` (PLAN 6.3).

    ``p_by_argument`` is keyed by argument ``path`` and must cover every rowable argument.
    With no rowable argument (E3) the gate's route stands and the status is ``skipped``.
    """
    band = band_for(call)
    base = dict(band=band, gate_route=call.route, tier=call.tier)
    rowable = rowable_arguments(call)
    if not rowable:
        return Decision(final_route=call.route, reason_code=REASON_KEEP,
                        reason_level=call.level, p_call=None, thresholds=None,
                        status=STATUS_SKIPPED, **base)

    scores: dict[str, float] = {}
    for arg in rowable:
        if arg.path not in p_by_argument:
            raise DecisionError(f"no probability for argument {arg.path!r}")
        p = p_by_argument[arg.path]
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p) \
                or not 0.0 <= p <= 1.0:
            raise DecisionError(f"probability for {arg.path!r} must be in [0, 1], got {p!r}")
        scores[arg.path] = float(p)
    p_call = max(scores.values())                      # D-S2-4: max over arguments
    tt = thresholds.for_tier(call.tier)
    p_raise = max((scores[a.path] for a in rowable if not single_weak_only(call, a)),
                  default=0.0)
    route, code = banded_route(band, call.route, p_call, p_raise, tt)
    level = _REASON_LEVEL.get(code, call.level)
    return Decision(final_route=route, reason_code=code, reason_level=level, p_call=p_call,
                    thresholds=tt, status=STATUS_DECIDED, p_by_argument=scores, **base)


# --- 6.4 ----------------------------------------------------------------------------------
def fail_closed(call: CallView, code: str) -> Decision:
    """The decision when Stage 2 cannot run: the gate's route, never lowered (PLAN 6.4)."""
    if code not in FAILURE_CODES:
        raise DecisionError(f"not a failure code: {code!r}")
    try:
        band = band_for(call)
    except Exception:      # a malformed view must still fail closed, not raise
        band = Band.JUDGED
    return Decision(band=band, gate_route=call.route, final_route=call.route,
                    reason_code=code, reason_level=0, p_call=None, thresholds=None,
                    tier=call.tier, status=STATUS_ERROR)
