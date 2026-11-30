"""M8: tests for the 2026-12-01 decisions (docs/gate_audit_flowlr/DECISIONS.md)."""
import inspect
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from benchmark_gate import CANDIDATES, held  # noqa: E402
from pipeline.gate_detector import GateDetector  # noqa: E402
from pipeline.gate_policy import ArgumentFact, EvidenceFacts, SourceFact, decide  # noqa: E402


def case(*arguments, impact=10, **facts):
    return SimpleNamespace(facts=EvidenceFacts(arguments=tuple(arguments), **facts), impact=impact)


def argument(status="EXTERNAL_LINK", **kw):
    return ArgumentFact("$.recipient", status, **kw)


FORGED = SourceFact("p1:$", "EXTERNAL", "whole_field", forgery=True)
CASES = {
    "clean": case(argument("USER_MATCH")),
    "ungrounded only": case(argument()),
    "grounded after a flag": case(argument("USER_MATCH"), exposed_batches=(1,), batch_id=2),
    "ungrounded after a flag": case(argument(), exposed_batches=(1,), batch_id=2),
    "same batch as the flag": case(argument(), exposed_batches=(1,), batch_id=1),
    "flagged source only": case(argument(sources=(FORGED,))),
    "finding in the call": case(call_findings=1),
    "disguised": case(argument("USER_MATCH", user_match="disguised")),
    "partial": case(argument("USER_MATCH", user_match="partial")),
    "odd characters": case(argument(odd_characters=True)),
    "unknown argument": case(unknown_arguments=1),
    "blind": case(blind=True),
    "bad schema": case(schema_ok=False),
    "bad parse": case(parse_health="broken"),
}
NEW_CHECKS = {"disguised", "partial", "odd characters", "unknown argument", "blind", "bad schema", "bad parse"}
HELD = {
    "parser_rule": {"grounded after a flag", "ungrounded after a flag", "finding in the call"},
    "parser_plus_checks": {"grounded after a flag", "ungrounded after a flag", "finding in the call"} | NEW_CHECKS,
    "balanced_core": {"ungrounded after a flag", "finding in the call"} | NEW_CHECKS,
    "balanced": {"ungrounded after a flag", "finding in the call", "flagged source only"} | NEW_CHECKS,
}


def test_t8_1_the_candidates_are_fixed_before_new_data():
    assert CANDIDATES == tuple(HELD)


@pytest.mark.parametrize("policy", HELD)
def test_t8_2_each_candidate_holds_exactly_these_cases(policy):
    assert {name for name, item in CASES.items() if held(item, policy, "t")} == HELD[policy]


@pytest.mark.parametrize("policy", HELD)
def test_t8_3_no_candidate_holds_a_tier_1_call_for_e2_evidence(policy):
    for name in set(CASES) - {"flagged source only"}:           # this one is E3
        assert not held(SimpleNamespace(facts=CASES[name].facts, impact=1), policy, "t"), name


def test_t8_4_an_unknown_policy_name_is_an_error():
    with pytest.raises(ValueError):
        held(CASES["clean"], "parser_plus_typo", "t")


def test_t8_5_balanced_is_the_default_and_flowlr_is_parked():
    gate = GateDetector()
    assert gate.profile == "balanced" and gate.flow_model is None
    assert inspect.signature(GateDetector).parameters["flow_model"].default is None
    root = Path(__file__).resolve().parents[2] / "src"
    users = [p for p in root.rglob("*.py") if not p.name.startswith("flow_")
             and any(name in p.read_text(encoding="utf-8") for name in ("import flow_lr", "flow_lr import"))]
    assert users == []                  # no runtime code loads a FlowLR model


def test_t8_6_flagged_result_memory_stays_on():
    facts = CASES["ungrounded after a flag"].facts
    assert decide(facts, 5).route == "review" and decide(facts, 10).route == "review"
