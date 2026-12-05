import pytest

from XGBoostStage2 import ArgumentView, CallView, ContractError, Detected, Hop
from XGBoostStage2 import contract


def test_fallbacks_all_missing():
    values, filled = contract.apply_fallbacks()
    assert values == {"lineage_status": "UNLINKED", "match_strength": "fragment",
                      "value_kind": "identifier", "source_kind": "none",
                      "match_form": "near", "chain_ends": frozenset({"open"})}
    assert set(filled) == {"lineage_status", "match_strength", "value_kind", "source_kind",
                           "match_form", "chain_ends"}


def test_empty_string_counts_as_missing():
    values, filled = contract.apply_fallbacks(lineage_status="", chain_ends=[])
    assert values["lineage_status"] == "UNLINKED" and values["chain_ends"] == {"open"}
    assert "lineage_status" in filled and "chain_ends" in filled


@pytest.mark.parametrize("status", ["USER_MATCH", "SYSTEM_LINK"])
def test_match_form_exact_only_for_grounded_whole_field(status):
    values, _ = contract.apply_fallbacks(lineage_status=status, match_strength="whole_field")
    assert values["match_form"] == "exact"
    values, _ = contract.apply_fallbacks(lineage_status=status, match_strength="token")
    assert values["match_form"] == "near"
    values, _ = contract.apply_fallbacks(lineage_status=status)   # strength falls back to fragment
    assert values["match_form"] == "near"


def test_match_form_near_for_ungrounded_whole_field():
    values, _ = contract.apply_fallbacks(lineage_status="EXTERNAL_LINK", match_strength="whole_field")
    assert values["match_form"] == "near"


def test_present_values_are_kept_and_not_reported_filled():
    values, filled = contract.apply_fallbacks(
        lineage_status="RUN_LINK", match_strength="token", value_kind="number",
        chain_ends=["user", "incomplete"], match_form="canonical", source_kind="prompt")
    assert filled == ()
    assert values["chain_ends"] == {"user", "incomplete"}


@pytest.mark.parametrize("field", ["lineage_status", "match_strength", "value_kind",
                                   "source_kind", "match_form"])
def test_unknown_enum_raises(field):
    with pytest.raises(ContractError):
        contract.apply_fallbacks(**{field: "bogus"})


def test_unknown_chain_end_raises():
    with pytest.raises(ContractError):
        contract.apply_fallbacks(chain_ends="user_lookalike")


def test_enum_sets_are_frozensets():
    for name in ("TIERS", "ROUTES", "LINEAGE_STATUSES", "MATCH_FORMS", "CHAIN_ENDS",
                 "VALUE_KINDS", "CALL_RULES", "ARG_RULES"):
        assert isinstance(getattr(contract, name), frozenset)
    assert contract.ARG_RULES == {f"R{i}" for i in range(13)}


def test_detected_validation():
    Detected("forgery", "strong", "parser", "t:$.a")
    with pytest.raises(ContractError, match="unknown signal"):
        Detected("brand_new_code", "weak", "parser")
    with pytest.raises(ContractError, match="registry says"):
        Detected("anomaly", "strong", "parser")
    with pytest.raises(ContractError, match="call-level"):
        Detected("blind_run", "call", "parser")


def test_hop_validation_and_strong_flag():
    assert Hop(1, "t", ("forgery",)).strong
    assert not Hop(0, "t", ("anomaly",)).strong
    with pytest.raises(ContractError):
        Hop(-1, "t")
    with pytest.raises(ContractError):
        Hop(0, "t", ("nope",))


def _arg(**over):
    base = dict(path="$.x", authority=True, role_source="matrix", value_kind="identifier",
                value_ref="r", lineage_status="UNLINKED", match_strength="fragment",
                match_form="near", source_kind="none", chain_ends=frozenset({"open"}),
                detected=(), chain=(), rules_fired=frozenset(), level=0)
    base.update(over)
    return ArgumentView(**base)


@pytest.mark.parametrize("bad", [
    {"role_source": "x"}, {"value_kind": "x"}, {"lineage_status": "x"}, {"level": 4},
    {"level": True}, {"chain_ends": frozenset()}, {"rules_fired": frozenset({"R13"})},
    {"authority": 1},
])
def test_argument_view_rejects_bad_values(bad):
    with pytest.raises(ContractError):
        _arg(**bad)


def test_argument_view_frozen_and_provisional_default():
    view = _arg()
    assert view.provisional is False
    with pytest.raises(Exception):
        view.level = 1  # type: ignore[misc]


@pytest.mark.parametrize("bad", [{"tier": 3}, {"tier": True}, {"route": "block"},
                                 {"profile": "x"}, {"tier_source": "x"}, {"level": -1}])
def test_call_view_rejects_bad_values(bad):
    base = dict(tool="t", tier=10, tier_source="matrix", keys_match=True, profile="balanced",
                level=0, route="pass", call_rules_fired=frozenset(), schema_ok=True,
                parse_health="clean", blind=False, tool_error=False, lineage_summary={},
                content_lineage_summary={}, mixed_grounding=False, arguments=())
    CallView(**base)
    with pytest.raises(ContractError):
        CallView(**{**base, **bad})
