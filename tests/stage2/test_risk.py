"""P5: R = P x I, and what it may change."""
import itertools
import math

import pytest

from stage2.risk import combine, risk_score


def test_p5_1_risk_is_probability_times_impact():
    assert risk_score(0.7, 10) == pytest.approx(7.0)
    assert risk_score(0.7, 5) == pytest.approx(3.5) and risk_score(1.0, 1) == 1.0 and risk_score(0.0, 10) == 0.0


@pytest.mark.parametrize("p", [None, math.nan, math.inf, -0.1, 1.1, "0.5", True])
def test_p5_2_a_missing_or_invalid_probability_is_never_zero(p):
    assert risk_score(p, 10) is None
    found = combine("alert", p, 10, theta=3.0, approved=True)
    assert (found.p, found.r, found.status, found.review) == (None, None, "not available", False)
    assert combine("review", p, 10, theta=3.0, approved=True).review       # the rules still decide


@pytest.mark.parametrize("impact", [0, 2, None, 10.0, True, "10"])
def test_p5_2b_an_invalid_impact_is_an_error(impact):
    with pytest.raises(ValueError):
        risk_score(0.5, impact)


def test_p5_3_stage_2_never_cancels_a_rule_or_removes_allow():
    routes = ("pass", "alert", "review", "restricted")
    for route, p, impact, theta, approved in itertools.product(
            routes, (None, 0.0, 0.3, 1.0), (1, 5, 10), (0.0, 3.0, None), (True, False)):
        found = combine(route, p, impact, theta=theta, approved=approved)
        if route in ("review", "restricted"):
            assert found.review and found.required_by_rules
        if found.review and route != "restricted":
            assert found.options == ("allow", "deny", "evidence_only")
        if route == "restricted":
            assert "allow" not in found.options
        if not found.review:
            assert found.options == ()


def test_p5_4_only_an_approved_model_can_add_a_review():
    assert not combine("alert", 0.9, 10, theta=3.0, approved=False).review
    found = combine("alert", 0.9, 10, theta=3.0, approved=True)
    assert found.review and not found.required_by_rules
    assert not combine("alert", 0.9, 10, theta=3.0, approved="yes").review
    assert not combine("alert", 0.9, 10, theta=None, approved=True).review
    assert not combine("alert", 0.9, 10, theta=math.nan, approved=True).review


def test_p5_5_tier_1_calls_are_not_reviewed_because_of_stage_2():
    assert not combine("pass", 1.0, 1, theta=0.0, approved=True).review
    assert combine("pass", 0.6, 5, theta=3.0, approved=True).review           # exactly at the cut-off


def test_p5_6_scores_are_hidden_from_people_until_approved():
    scores = {"s_call": 0.0, "s_path": 0.25, "h": 1.0, "n": 0.6, "g": 0.55}
    hidden = combine("review", 0.7, 10, theta=3.0, approved=False, scores=scores, trace=("a <- user",))
    assert hidden.shown() == {"impact": 10, "trace": ["a <- user"], "stage_2": "not available"}
    shown = combine("review", 0.7, 10, theta=3.0, approved=True, scores=scores).shown()
    assert shown["stage_2"] == {"p": 0.7, "r": 7.0, "scores": scores}
    assert hidden.logged()["p"] == 0.7 and hidden.logged()["scores"] == scores
    assert hidden.logged()["status"] == "shadow"


def test_p5_7_an_unknown_route_is_an_error():
    with pytest.raises(ValueError):
        combine("maybe", 0.5, 10, theta=3.0, approved=True)
