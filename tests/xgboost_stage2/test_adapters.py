from types import SimpleNamespace as NS

import pytest

from XGBoostStage2 import ContractError, from_policy7
from xgb_helpers import make_argument, make_record, mutated


# --- policy 7 -------------------------------------------------------------------------------
def test_from_policy7_normal_record():
    view = from_policy7(make_record())
    assert (view.tool, view.tier, view.route, view.level) == ("tool_pay", 10, "review", 2)
    assert view.call_rules_fired == {"C2"} and view.mixed_grounding
    assert view.schema_ok and view.parse_health == "clean" and not view.blind
    assert view.policy_version == "gate-policy-7" and not view.provisional
    arg = view.arguments[0]
    assert arg.lineage_status == "EXTERNAL_LINK" and arg.match_form == "decoded"
    assert arg.chain_ends == {"open"} and arg.rules_fired == {"R1", "R3"} and arg.level == 3
    assert [d.code for d in arg.detected] == ["encoded_payload", "anomaly"]
    assert arg.chain[0].strong and arg.value_ref == "hmac:9f2c" and not arg.provisional


def test_policy7_fallbacks_for_missing_lineage():
    arg = make_argument(lineage={}, value_kind=None)
    arg.pop("value_kind")
    view = from_policy7(make_record(arguments=[arg])).arguments[0]
    assert (view.lineage_status, view.match_strength, view.value_kind) == (
        "UNLINKED", "fragment", "identifier")
    assert (view.match_form, view.source_kind, view.chain_ends) == ("near", "none", {"open"})


def test_policy7_exact_fallback_for_grounded_whole_field():
    arg = make_argument(lineage={"status": "USER_MATCH", "match_strength": "whole_field"})
    view = from_policy7(make_record(arguments=[arg])).arguments[0]
    assert view.match_form == "exact"


def test_policy7_chain_ends_list_with_incomplete():
    arg = make_argument(lineage={"status": "RUN_LINK", "chain_ends": ["user", "incomplete"]})
    view = from_policy7(make_record(arguments=[arg])).arguments[0]
    assert view.chain_ends == {"user", "incomplete"}


@pytest.mark.parametrize("record", [
    mutated(make_record(), "call", "tier", value=7),
    mutated(make_record(), "call", "route", value="block"),
    mutated(make_record(), "arguments", 0, "lineage", "status", value="MAYBE_LINK"),
    mutated(make_record(), "arguments", 0, "lineage", "match_form", value="fuzzy"),
    mutated(make_record(), "arguments", 0, "lineage", "chain_ends", value="nowhere"),
    mutated(make_record(), "arguments", 0, "value_kind", value="blob"),
    mutated(make_record(), "arguments", 0, "role_source", value="guess"),
    mutated(make_record(), "arguments", 0, "rules_fired", value=[{"rule": "R99", "level": 1}]),
    mutated(make_record(), "call", "call_rules_fired", value=[{"rule": "C9", "level": 1}]),
])
def test_policy7_unknown_enum_raises(record):
    with pytest.raises(ContractError):
        from_policy7(record)


def test_policy7_unknown_signal_code_raises():
    det = [{"code": "shiny_new", "class": "weak", "module": "parser"}]
    with pytest.raises(ContractError, match="unknown signal"):
        from_policy7(make_record(arguments=[make_argument(detected=det)]))
    flags = [{"hop": 0, "tool": "t", "flags": ["shiny_new"]}]
    with pytest.raises(ContractError, match="unknown signal"):
        from_policy7(make_record(arguments=[make_argument(chain=flags)]))


@pytest.mark.parametrize("record", [
    {k: v for k, v in make_record().items() if k != "policy"},
    {**make_record(), "extra": 1},
    mutated(make_record(), "call", "surprise", value=1),
    mutated(make_record(), "arguments", 0, "surprise", value=1),
    mutated(make_record(), "summary", "mixed_grounding", value="yes"),
    mutated(make_record(), "arguments", 0, "level", value=9),
    mutated(make_record(), "arguments", 0, "authority", value="true"),
    mutated(make_record(), "arguments", 0, "detected", value="nope"),
])
def test_policy7_strict_shape(record):
    with pytest.raises(ContractError):
        from_policy7(record)


def test_policy7_missing_required_argument_key():
    arg = make_argument()
    del arg["value_ref"]
    with pytest.raises(ContractError, match="missing"):
        from_policy7(make_record(arguments=[arg]))
