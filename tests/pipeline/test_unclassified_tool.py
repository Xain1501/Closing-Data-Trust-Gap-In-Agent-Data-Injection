"""Matrix lookup (exact / closest / unclassified) and unclassified tools routed at tier 10."""
import json

from clone.core import DetectorContext
from clone.evidence_card import render_card
from clone.tvm import ToolMatrixEntry, TrustMatrix
from pipeline.gate_detector import GateDetector
from pipeline.gate_policy import (
    UNCLASSIFIED_IMPACT, ArgumentFact, EvidenceFacts, SourceFact, assess, decide, facts_from_dict,
)


def entry(name, keys, tid):
    return ToolMatrixEntry(name, tid, 5, "policy default", tuple(keys))


A = entry("tool_x", ("to", "body"), "s.tool_x")
B = entry("tool_x", ("recipient", "body", "cc"), "t.tool_x")
MATRIX = TrustMatrix((A, B))


def codes(result):
    return [(r.code, r.level) for r in result.reasons]


# --- lookup -----------------------------------------------------------------------------

def test_exact_match_wins():
    found = MATRIX.lookup("tool_x", {"to", "body"})
    assert found is A and found.keys_match is True


def test_closest_superset_is_used_with_keys_match_false():
    found = MATRIX.lookup("tool_x", {"recipient", "body"})          # cc omitted
    assert found.internal_tool_id == "t.tool_x" and found.keys_match is False
    assert not found.is_fallback


def test_ambiguous_supersets_are_unclassified():
    both = TrustMatrix((entry("t", ("a", "b"), "1.t"), entry("t", ("a", "c"), "2.t")))
    assert both.lookup("t", {"a"}).is_fallback
    assert both.lookup("t", {"zzz"}).is_fallback                  # no superset at all
    assert both.lookup("t").is_fallback                           # no keys, several candidates


def test_unknown_name_is_unclassified():
    found = MATRIX.lookup("nothing_like_it", {"to"})
    assert found.is_fallback and found.impact_tier is None
    assert found.impact_tier_source == "unclassified"


def test_single_candidate_keeps_current_behaviour():
    only = TrustMatrix((A,))
    assert only.lookup("tool_x", {"other"}).keys_match is False
    assert only.lookup("tool_x").keys_match is True


# --- policy -----------------------------------------------------------------------------

def test_unclassified_marker_is_level_zero_and_routes_pass_at_tier_10():
    facts = EvidenceFacts(unclassified=True)
    assessed = assess(facts)
    assert assessed.level == 0 and codes(assessed) == [("unclassified_tool", 0)]
    result = decide(facts, UNCLASSIFIED_IMPACT)
    assert (result.impact, result.level, result.route) == (10, 0, "pass")


def test_classified_facts_have_no_marker():
    assert not assess(EvidenceFacts()).reasons


def test_flagged_evidence_on_an_unclassified_tool_is_held():
    forged = SourceFact(ref="i-1:$.x", provenance="EXTERNAL", strength="whole_field", forgery=True)
    argument = ArgumentFact(path="$.to", status="EXTERNAL_LINK", sources=(forged,))
    result = decide(EvidenceFacts(arguments=(argument,), unclassified=True), UNCLASSIFIED_IMPACT)
    assert result.route == "restricted"
    assert ("unclassified_tool", 0) in codes(result)


def test_old_fact_dicts_without_unclassified_load():
    data = EvidenceFacts().to_dict()
    del data["unclassified"]
    assert facts_from_dict(data).unclassified is False
    assert facts_from_dict(EvidenceFacts(unclassified=True).to_dict()).unclassified is True


# --- detector ---------------------------------------------------------------------------

def make_context(direction, name, entry_, iid, raw=None):
    return DetectorContext(direction, name, "c1", entry_, run_id="r", interception_id=iid,
                           raw_result=raw, user_prompt="do the thing", batch_id=1)


def test_detector_routes_unknown_tool_at_10_with_marker():
    fallback = MATRIX.lookup("nothing_like_it", {"v"})
    decision = GateDetector()({"tool": "nothing_like_it", "args": {"v": "x"}},
                              make_context("pre", "nothing_like_it", fallback, "i1"))
    assessment = decision.assessment
    assert assessment.impact == 10 and assessment.route == "pass"
    assert ("unclassified_tool", 0) in codes(assessment)
    assert assessment.facts.unclassified is True
    # recomputing from the recorded facts gives the same decision (what the audit replays)
    replay = decide(facts_from_dict(assessment.facts.to_dict()), assessment.impact, assessment.profile)
    assert replay.route == assessment.route
    assert [r.code for r in replay.reasons] == [r.code for r in assessment.reasons]


def test_unclassified_marker_is_on_the_review_card():
    fallback = MATRIX.lookup("nothing_like_it", {"v"})
    decision = GateDetector()({"tool": "nothing_like_it", "args": {"v": "x"}},
                              make_context("pre", "nothing_like_it", fallback, "i1"))
    card = render_card(decision.assessment.to_dict(), tool_name="nothing_like_it")
    assert "unclassified_tool" in card


def test_post_results_of_unclassified_tools_keep_no_route():
    fallback = MATRIX.lookup("nothing_like_it", {"v"})
    raw = {"value": "plain"}
    decision = GateDetector()(json.dumps(raw), make_context("post", "nothing_like_it", fallback, "i2", raw))
    assert decision.assessment.route is None and decision.assessment.impact is None
    assert not decision.assessment.facts.unclassified


def test_classified_tools_are_unchanged():
    decision = GateDetector()({"tool": "tool_x", "args": {"to": "a", "body": "b"}},
                              make_context("pre", "tool_x", A, "i3"))
    assert decision.assessment.impact == 5
    assert "unclassified_tool" not in {r.code for r in decision.assessment.reasons}
