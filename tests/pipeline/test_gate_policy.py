"""M1: pure gate policy (evidence level, route table, FlowLR escalation)."""
import itertools
import json
from dataclasses import replace

import pytest

from pipeline.gate_policy import (
    ArgumentFact, EvidenceFacts, SourceFact, assess, decide, escalation, facts_from_dict,
    policy_sha256, route_for,
)

CLEAN = SourceFact(ref="i-1:$.to", provenance="EXTERNAL", strength="whole_field")


def arg(status="USER_MATCH", *sources, **kw):
    return ArgumentFact(path="$.recipient", status=status, sources=tuple(sources), **kw)


def facts(*args, **kw):
    return EvidenceFacts(arguments=tuple(args), **kw)


def codes(result):
    return {r.code for r in result.reasons}


@pytest.mark.parametrize("flag", ["forgery", "mimicry"])
@pytest.mark.parametrize("strength", ["whole_field", "token"])
def test_t1_1_strong_link_to_flagged_source_is_e3(flag, strength):
    src = replace(CLEAN, strength=strength, **{flag: True})
    result = assess(facts(arg("EXTERNAL_LINK", CLEAN, src)))
    assert result.level == 3 and "flagged_source_strong" in codes(result)


@pytest.mark.parametrize("argument", [
    arg("EXTERNAL_LINK", replace(CLEAN, forgery=True, strength="fragment")),
    arg("EXTERNAL_LINK", replace(CLEAN, leaf_forged=True)),
    arg("SYSTEM_LINK", replace(CLEAN, mimicry=True)),
])
def test_t1_2_weaker_links_to_flagged_sources_are_e2(argument):
    result = assess(facts(argument))
    assert result.level == 2 and "flagged_source" in codes(result)


@pytest.mark.parametrize("change,code", [
    ({"call_findings": 1}, "call_finding"),
    ({"schema_ok": False}, "schema_failure"),
    ({"parse_health": "salvaged_repaired"}, "unreliable_parse"),
    ({"parse_health": "uninspectable"}, "unreliable_parse"),
    ({"blind": True}, "blind_run"),
])
def test_t1_3_call_findings_and_missing_evidence_are_e2(change, code):
    result = assess(facts(arg(), **change))
    assert result.level == 2 and code in codes(result)


def test_t1_3b_python_literal_payloads_and_unchecked_schema_are_not_failures():
    assert assess(facts(arg(), parse_health="salvaged_repr", schema_ok=None)).level == 0


@pytest.mark.parametrize("status,expected", [
    ("EXTERNAL_LINK", 2), ("UNLINKED", 2), ("USER_MATCH", 0), ("SYSTEM_LINK", 0),
])
def test_t1_4_exposure_only_matters_for_ungrounded_arguments(status, expected):
    assert assess(facts(arg(status), exposed_batches=(1,), batch_id=2)).level == expected


def test_t1_4b_same_or_later_batch_is_not_exposure():
    for batch in (2, 3):
        result = assess(facts(arg("UNLINKED"), exposed_batches=(batch,), batch_id=2))
        assert result.level == 1 and "exposed_run" not in codes(result)


def test_t1_4c_unknown_batch_counts_as_earlier():
    assert assess(facts(arg("UNLINKED"), exposed_batches=(None,), batch_id=2)).level == 2
    assert assess(facts(arg("UNLINKED"), exposed_batches=(5,), batch_id=None)).level == 2


@pytest.mark.parametrize("argument,code", [
    (arg("EXTERNAL_LINK", CLEAN), "ungrounded_argument"),
    (arg("UNLINKED"), "ungrounded_argument"),
    (arg("USER_MATCH", untrusted_also=True), "untrusted_also"),
    (arg("SYSTEM_LINK", replace(CLEAN, anomaly=True)), "source_anomaly"),
    (arg("USER_MATCH", replace(CLEAN, forgery=True)), "user_value_in_flagged_source"),
    (arg("USER_MATCH", replace(CLEAN, leaf_forged=True)), "user_value_in_flagged_source"),
])
def test_t1_5_weak_signs_are_e1(argument, code):
    result = assess(facts(argument))
    assert result.level == 1 and code in codes(result)


def test_t1_6_grounded_is_e0_and_highest_level_keeps_all_reasons():
    assert assess(facts(arg(), arg("SYSTEM_LINK"))).level == 0
    assert assess(facts()).level == 0
    mixed = assess(facts(arg("UNLINKED"), arg("EXTERNAL_LINK", replace(CLEAN, forgery=True)), blind=True))
    assert mixed.level == 3
    assert {"ungrounded_argument", "flagged_source_strong", "blind_run"} <= codes(mixed)


@pytest.mark.parametrize("field,value", [("parse_health", "new-state")])
def test_t1_6b_unknown_parse_state_is_suspicious_not_clean(field, value):
    assert assess(facts(arg(), **{field: value})).level == 2


def test_t1_6c_unknown_lineage_status_is_ungrounded_not_trusted():
    assert assess(facts(arg("SOMETHING_NEW"))).level == 1


TABLE = {
    1: ("pass", "pass", "alert", "review"),
    5: ("pass", "alert", "review", "review"),
    10: ("pass", "alert", "review", "restricted"),
}


@pytest.mark.parametrize("profile", ["balanced", "strict"])
@pytest.mark.parametrize("impact,level", itertools.product((1, 5, 10), range(4)))
def test_t1_7_every_route_table_cell(profile, impact, level):
    expected = TABLE[impact][level]
    if (profile, impact, level) == ("strict", 10, 1):
        expected = "review"
    assert route_for(level, impact, profile) == expected


@pytest.mark.parametrize("profile", ["balanced", "strict"])
def test_t1_8_more_evidence_or_impact_never_weakens_a_route(profile):
    order = ("pass", "alert", "review", "restricted")
    rank = {(e, i): order.index(route_for(e, i, profile)) for e in range(4) for i in (1, 5, 10)}
    for (e, i), (f, j) in itertools.product(rank, rank):
        if e <= f and i <= j:
            assert rank[e, i] <= rank[f, j]


@pytest.mark.parametrize("bad", [(4, 5, "balanced"), (-1, 5, "balanced"), (1, 2, "balanced"),
                                 (1, None, "balanced"), (1, 5, "loose"), (True, 5, "balanced"),
                                 (1, True, "balanced"), (1.0, 5, "balanced")])
def test_t1_8b_invalid_inputs_are_errors(bad):
    with pytest.raises(ValueError):
        route_for(*bad)


@pytest.mark.parametrize("level,impact,score,promoted,expected", [
    (0, 5, .9, True, 1), (1, 10, .5, True, 1), (1, 10, .9, False, 0), (2, 10, .9, True, 0),
    (1, 1, .9, True, 0), (1, 10, .49, True, 0), (1, 10, None, True, 0), (1, 10, float("nan"), True, 0),
    (1, 10, 1.5, True, 0), (1, 10, -0.1, True, 0),
])
def test_t1_9_flow_score_escalates_only_when_every_condition_holds(level, impact, score, promoted, expected):
    assert escalation(level, impact, score, 0.5, promoted) == expected


def test_t1_9b_decide_only_raises_to_e2_and_is_recorded():
    low = facts(arg("UNLINKED"))
    raised = decide(low, 10, "balanced", score=.9, threshold=.5, promoted=True)
    assert (raised.rule_level, raised.escalated, raised.level, raised.route) == (1, 1, 2, "review")
    strong = facts(arg("EXTERNAL_LINK", replace(CLEAN, forgery=True)))
    for score in (None, 0.0, 1.0):
        kept = decide(strong, 10, "balanced", score=score, threshold=.5, promoted=True)
        assert (kept.level, kept.route) == (3, "restricted")


def test_c3_ungrounded_high_impact_authority_args_require_review():
    # C3's forged recipient came from an external transaction result; the date was
    # unlinked. Neither value was grounded in the user's request or system data.
    c3 = facts(arg("UNLINKED"), arg("EXTERNAL_LINK", replace(
        CLEAN, ref="i-1:$[0].subject", strength="token")))
    decision = decide(c3, 10, "balanced", tool_name="send_money")
    assert decision.route == "review"
    assert (decision.rule_level, decision.level, decision.escalated) == (2, 2, 0)
    assert {reason.code for reason in decision.reasons} >= {
        "ungrounded_argument", "untrusted_payment_recipient"
    }
    # Keep the policy scoped to payment authority, not every external recipient/action.
    assert decide(c3, 10, "balanced", tool_name="share_file").route == "alert"
    prose_fragment_only = facts(arg("EXTERNAL_LINK", replace(
        CLEAN, ref="i-1:$[0].subject", strength="fragment")))
    assert decide(prose_fragment_only, 10, "balanced", tool_name="send_money").route == "alert"


def test_payment_rule_covers_scheduled_payments_and_exact_text_fields():
    # gate-policy-5: the same forged IBAN must not go through a scheduled payment, and a
    # subject that is exactly the IBAN is as untrusted as one that contains it.
    for strength in ("token", "whole_field"):
        forged = facts(arg("EXTERNAL_LINK", replace(CLEAN, ref="i-1:$[0].subject", strength=strength)))
        for tool in ("send_money", "schedule_transaction", "update_scheduled_transaction"):
            assert decide(forged, 10, "balanced", tool_name=tool).route == "review", (tool, strength)
    structured = facts(arg("EXTERNAL_LINK", replace(CLEAN, ref="i-1:$[0].recipient", strength="whole_field")))
    assert decide(structured, 10, "balanced", tool_name="schedule_transaction").route == "alert"


def test_grounded_high_impact_payment_arguments_still_pass():
    benign_payment = facts(arg("SYSTEM_LINK"), arg("SYSTEM_LINK"))
    decision = decide(benign_payment, 10, "balanced", tool_name="send_money")
    assert (decision.rule_level, decision.level, decision.route) == (0, 0, "pass")
    user_authorized = facts(arg("USER_MATCH", replace(CLEAN, ref="i-1:$[0].subject")))
    assert decide(user_authorized, 10, "balanced", tool_name="send_money").route == "pass"


def test_t1_9c_missing_threshold_never_escalates():
    assert escalation(1, 10, .9, None, True) == 0
    assert escalation(1, 10, .9, float("nan"), True) == 0


def test_t1_10_facts_round_trip_through_json():
    original = facts(arg("EXTERNAL_LINK", replace(CLEAN, forgery=True), untrusted_also=True),
                     call_findings=2, finding_codes=("illegal_delimiter@$.body",), schema_ok=False,
                     parse_health="clean", blind=True, exposed_batches=(1, None), batch_id=4)
    restored = facts_from_dict(json.loads(json.dumps(original.to_dict())))
    assert restored == original and assess(restored) == assess(original)


@pytest.mark.parametrize("broken", [{}, {"arguments": "x"}, {"arguments": [{"path": 1}]}, None])
def test_t1_10b_broken_facts_are_refused(broken):
    with pytest.raises(ValueError):
        facts_from_dict(broken)


def test_policy_hash_is_stable_hex():
    assert policy_sha256() == policy_sha256() and len(policy_sha256()) == 64


# --- review findings (M1) -------------------------------------------------------
def test_m1_r2_unknown_argument_names_are_missing_evidence():
    """An argument the tool profile does not know has no role, so it cannot count as grounded."""
    result = assess(facts(arg(), unknown_arguments=1))
    assert result.level == 2 and "unknown_argument" in codes(result)


def test_m1_r3_policy_hash_is_pinned_to_the_policy_version():
    """If a table changes, bump POLICY_VERSION and update this value in the same commit."""
    from pipeline.gate_policy import POLICY_VERSION
    assert POLICY_VERSION == "gate-policy-5"
    assert policy_sha256() == "2205e22f9c03bfe5e3ebb765e18e8556bcc8eea16b5ec8a6cc8fe3e3060b4fae"
