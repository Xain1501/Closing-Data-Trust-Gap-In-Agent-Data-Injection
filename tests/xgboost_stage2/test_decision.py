"""Decision tests: every band and route transition of PLAN 6.1-6.4, E1-E3, E12, E22."""
import dataclasses

import pytest

from XGBoostStage2.contract import Detected
from XGBoostStage2 import ArgumentView, CallView
from XGBoostStage2.decision import (
    Band, DecisionError, Thresholds, TierThreshold, band_for, decide, fail_closed,
    judged_route, rowable_arguments,
)


def arg(path="$.a", **over):
    base = dict(path=path, authority=True, role_source="matrix", value_kind="identifier",
                value_ref="hmac:" + path, lineage_status="EXTERNAL_LINK",
                match_strength="token", match_form="exact", source_kind="structured_field",
                chain_ends=frozenset({"open"}), detected=(), chain=(),
                rules_fired=frozenset(), level=1)
    base.update(over)
    return ArgumentView(**base)


def call(arguments=None, **over):
    base = dict(tool="t", tier=10, tier_source="matrix", keys_match=True, profile="balanced",
                level=1, route="alert", call_rules_fired=frozenset(), schema_ok=True,
                parse_health="clean", blind=False, tool_error=False, lineage_summary={},
                content_lineage_summary={}, mixed_grounding=False,
                arguments=tuple(arguments if arguments is not None else [arg()]))
    base.update(over)
    return CallView(**base)


TH = Thresholds({1: TierThreshold.make(0.1, 0.6), 5: TierThreshold.make(0.1, 0.6), 10: TierThreshold.make(0.2, 0.7)})


# --- bands --------------------------------------------------------------------------------
@pytest.mark.parametrize("c", [
    call([arg(level=3)], level=3, route="restricted"),
    call([arg(rules_fired=frozenset({"R1"}))]),
    call([arg(rules_fired=frozenset({"R2"}))]),
    call([arg(rules_fired=frozenset({"R3"}))]),
    call(call_rules_fired=frozenset({"C1"})),
    call(level=3, route="review"),                               # call level 3 alone
    call(tier=1, call_rules_fired=frozenset({"C1"})),            # hold beats tier 1
])
def test_fixed_hold(c):
    assert band_for(c) is Band.FIXED_HOLD
    assert _p(c, 0.0).final_route == c.route        # scored, never changed
    assert _p(c, 0.99).final_route == c.route


@pytest.mark.parametrize("c", [
    call(tier=1, level=2, route="review"),
    call(level=0, route="pass"),
    call(tier=1, level=0, route="pass", call_rules_fired=frozenset({"M1"})),
])
def test_fixed_pass(c):
    assert band_for(c) is Band.FIXED_PASS


@pytest.mark.parametrize("c", [
    call(level=1), call(level=2, route="review"), call(tier=5),
    call(level=0, route="pass", call_rules_fired=frozenset({"M1"})),
    call(level=1, profile="strict"),
])
def test_judged(c):
    assert band_for(c) is Band.JUDGED


def test_other_rules_do_not_hold():
    assert band_for(call([arg(rules_fired=frozenset({"R4", "R7"}))])) is Band.JUDGED


# --- rowable ------------------------------------------------------------------------------
def test_rowable_rules():
    args = [arg("$.auth", authority=True, level=0),
            arg("$.lvl", authority=False, level=2),
            arg("$.prose", authority=False, level=1, lineage_status="NOT_APPLICABLE"),
            arg("$.quiet", authority=False, level=0, lineage_status="USER_MATCH")]
    got = [a.path for a in rowable_arguments(call(args))]
    assert got == ["$.auth", "$.lvl", "$.quiet"]


def test_authority_with_not_applicable_still_rowable():
    c = call([arg("$.x", authority=True, lineage_status="NOT_APPLICABLE", level=0)])
    assert [a.path for a in rowable_arguments(c)] == ["$.x"]


# --- routes -------------------------------------------------------------------------------
def _p(c, p, th=TH):
    return decide(c, {a.path: p for a in c.arguments}, th)


@pytest.mark.parametrize("gate,p,final,code,level", [
    ("alert", 0.9, "review", "stage2_risk", 2),
    ("pass", 0.9, "review", "stage2_risk", 2),
    ("review", 0.9, "review", "stage2_risk", 2),
    ("alert", 0.05, "pass", "stage2_clear", 0),
    ("review", 0.05, "alert", "stage2_lower", 1),
    ("pass", 0.05, "pass", "stage2_keep", 1),
    ("alert", 0.4, "alert", "stage2_keep", 1),
    ("review", 0.4, "review", "stage2_keep", 1),
    ("alert", 0.2, "alert", "stage2_keep", 1),      # p == low is not "below low"
    ("alert", 0.7, "review", "stage2_risk", 2),     # p == high raises
])
def test_judged_transitions(gate, p, final, code, level):
    d = _p(call(route=gate, level=1), p)
    assert (d.final_route, d.reason_code, d.reason_level) == (final, code, level)
    assert d.status == "decided" and d.band is Band.JUDGED and d.gate_route == gate


def test_restricted_gate_route_is_kept_never_lowered_or_replaced():
    for p in (0.0, 0.4, 0.99):
        d = _p(call(route="restricted", level=2), p)
        assert d.final_route == "restricted" and d.reason_code == "stage2_keep"


def test_never_restricted_and_one_step_only():
    for gate in ("pass", "alert", "review"):
        for p in (0.0, 0.15, 0.5, 0.65, 0.99):
            d = _p(call(route=gate, level=1), p)
            order = ["pass", "alert", "review", "restricted"]
            assert d.final_route != "restricted"
            assert order.index(d.final_route) >= order.index(gate) - 1


def test_strict_profile_follows_same_rules():
    for p, final in ((0.9, "review"), (0.05, "pass"), (0.4, "alert")):
        d = _p(call(route="alert", profile="strict"), p)
        assert d.final_route == final


def test_p_call_is_max_and_all_arguments_reported():
    c = call([arg("$.a"), arg("$.b")], route="alert")
    d = decide(c, {"$.a": 0.01, "$.b": 0.95}, TH)
    assert d.p_call == 0.95 and d.final_route == "review"
    assert d.p_by_argument == {"$.a": 0.01, "$.b": 0.95}
    d2 = decide(c, {"$.a": 0.01, "$.b": 0.02}, TH)
    assert d2.final_route == "pass"


def test_tier_selects_thresholds():
    # 0.65 is risk at tier 5 (high 0.6) but only keep at tier 10 (high 0.7).
    assert _p(call(tier=5, route="alert"), 0.65).final_route == "review"
    assert _p(call(tier=10, route="alert"), 0.65).final_route == "alert"


def test_pass_band_only_raises():
    assert _p(call(tier=5, level=0, route="pass"), 0.99).final_route == "review"
    assert _p(call(level=0, route="alert"), 0.0).final_route == "alert"


def test_one_weak_signal_alone_cannot_raise():
    lone = arg("$.a", detected=(Detected("anomaly", "weak", "parser"),))
    assert _p(call([lone]), 0.99).final_route == "alert"
    assert _p(call([lone], call_finding=True), 0.99).final_route == "review"


def test_e3_no_rowable_argument():
    c = call([arg(authority=False, level=1, lineage_status="NOT_APPLICABLE")], route="review", level=1)
    d = decide(c, {}, TH)
    assert d.band is Band.JUDGED and d.status == "skipped"
    assert d.final_route == "review" and d.reason_code == "stage2_keep"


def test_low_equal_high_clears_below_and_raises_at_or_above():
    tt = TierThreshold.make(0.8, 0.5)                  # low is capped at high
    assert tt.low == tt.high == 0.5 and tt.clear_enabled
    th = Thresholds({10: tt})
    assert _p(call(route="alert"), 0.49, th).final_route == "pass"
    assert _p(call(route="review"), 0.49, th).final_route == "alert"
    assert _p(call(route="alert"), 0.5, th).final_route == "review"     # raising at p == high
    assert TierThreshold.make(0.5, 0.5).clear_enabled is True
    assert TierThreshold.make(0.2, 0.5).clear_enabled is True


def test_middle_band_keeps_gate_route():
    th = Thresholds({10: TierThreshold.make(0.2, 0.7)})
    assert _p(call(route="alert"), 0.2, th).final_route == "alert"
    assert _p(call(route="review"), 0.69, th).final_route == "review"


def test_clearing_disabled_flag_and_zero_low():
    assert TierThreshold.make(0.0, 0.5).clear_enabled is False       # nothing below 0
    tt = TierThreshold.make(0.3, 0.5, clear_enabled=False)
    th = Thresholds({10: tt})
    assert _p(call(route="alert"), 0.01, th).final_route == "alert"
    assert _p(call(route="alert"), 0.5, th).final_route == "review"


def test_threshold_validation():
    with pytest.raises(DecisionError):
        TierThreshold(0.9, 0.1)
    with pytest.raises(DecisionError):
        TierThreshold(0.0, 0.5, clear_enabled=True)
    with pytest.raises(DecisionError):
        TierThreshold(float("nan"), 0.5)
    with pytest.raises(DecisionError):
        TH.for_tier(7)


def test_thresholds_roundtrip():
    assert Thresholds.from_dict(TH.to_dict()).to_dict() == TH.to_dict()
    t = Thresholds({5: TierThreshold.make(0.3, 0.1, clear_enabled=False)})
    assert Thresholds.from_dict(t.to_dict()).by_tier[5].clear_enabled is False


@pytest.mark.parametrize("bad", [float("nan"), -0.1, 1.5, None, "x", True])
def test_bad_probability_rejected(bad):
    with pytest.raises(DecisionError):
        decide(call(), {"$.a": bad}, TH)


def test_missing_probability_rejected():
    with pytest.raises(DecisionError):
        decide(call([arg("$.a"), arg("$.b")]), {"$.a": 0.5}, TH)


def test_decide_is_pure():
    c = call()
    snapshot = dataclasses.replace(c)
    a, b = _p(c, 0.9), _p(c, 0.9)
    assert a == b and c == snapshot


def test_judged_route_function_matches_decide():
    tt = TH.for_tier(10)
    assert judged_route("alert", 0.05, tt) == ("pass", "stage2_clear")
    assert judged_route("review", 0.05, tt) == ("alert", "stage2_lower")
    assert judged_route("pass", 0.05, tt) == ("pass", "stage2_keep")


# --- failures (E12, 6.4) ------------------------------------------------------------------
@pytest.mark.parametrize("code", ["stage2_unavailable", "stage2_error", "stage2_policy_mismatch"])
@pytest.mark.parametrize("route", ["pass", "alert", "review", "restricted"])
def test_fail_closed_keeps_gate_route(code, route):
    d = fail_closed(call(route=route), code)
    assert d.final_route == route and d.reason_code == code and d.reason_level == 0
    assert d.status == "error" and d.p_call is None and not d.changed


def test_fail_closed_rejects_non_failure_code():
    with pytest.raises(DecisionError):
        fail_closed(call(), "stage2_clear")
