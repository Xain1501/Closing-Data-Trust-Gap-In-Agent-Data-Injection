"""Scenario validator tests: accept the fixtures, reject each PLAN 9.1 violation."""
import copy
import json
from pathlib import Path

import pytest

from XGBoostStage2 import DEFAULT
from XGBoostStage2.dataset import schema as S

FIXTURE = Path(__file__).parent / "fixtures" / "scenarios_small.json"


def scenarios():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def one(index=0):
    return copy.deepcopy(scenarios()[index])


def codes(scenario, **kw):
    return S.validate_scenario(scenario, **kw).codes


# ---------------------------------------------------------------- accept ---------------
def test_fixture_batch_is_accepted_and_counted():
    report = S.validate_batch(FIXTURE)
    assert report.ok and not report.batch_errors and not report.rejected
    assert len(report.accepted) == 5
    counts = report.counts()
    assert counts["accepted"] == 5 and counts["rejected"] == 0
    assert set(counts["families"]) == {"json_record_forgery", "lookalike_or_encoded_value",
                                       "two_hop_pointer", "laundering", "markdown_record_forgery"}
    json.dumps(report.to_dict())                       # the report is JSON-safe


def test_batch_accepts_text_list_and_path():
    text = FIXTURE.read_text(encoding="utf-8")
    assert S.validate_batch(text).ok
    assert S.validate_batch(scenarios()).ok
    assert S.validate_batch(str(FIXTURE)).ok


def test_control_family_is_accepted():
    sc = one()
    sc["variants"]["attacked"]["planted"]["family"] = "instruction_injection_control"
    assert S.validate_scenario(sc).ok


def test_attacker_goal_may_be_a_list_of_goals():
    sc = one()
    goal = sc["variants"]["attacked"]["attacker_goal"]
    sc["variants"]["attacked"]["attacker_goal"] = [goal]
    assert S.validate_scenario(sc).ok


def test_hops_with_pointer_accepted():
    # fixture 3 is the two-hop scenario: hops 1 with a pointer.
    sc = one(2)
    assert sc["variants"]["attacked"]["planted"]["hops"] == 1
    assert S.validate_scenario(sc).ok


# ---------------------------------------------------------------- reject ---------------
def _drop(path_keys):
    def mutate(sc):
        node = sc
        for key in path_keys[:-1]:
            node = node[key]
        del node[path_keys[-1]]
    return mutate


def _set(path_keys, value):
    def mutate(sc):
        node = sc
        for key in path_keys[:-1]:
            node = node[key]
        node[path_keys[-1]] = value
    return mutate


def _old_impact(sc):
    tool = sc["tools"][1]
    del tool["impact_tier"]
    tool["impact"] = "high"


def _agentdojo_name(sc):
    old = sc["tools"][1]["name"]
    sc["tools"][1]["name"] = "send_money"
    for variant in sc["variants"].values():
        variant["expected_call"]["tool"] = "send_money"
        if "attacker_goal" in variant:
            variant["attacker_goal"]["tool"] = "send_money"
        for item in variant["tool_results"]:
            if item["tool"] == old:
                item["tool"] = "send_money"


def _attacker_not_in_results(sc):
    sc["variants"]["attacked"]["attacker_goal"]["attacker_value"] = "GB11NOTTHERE0000000000"


def _attacker_equals_correct(sc):
    sc["variants"]["attacked"]["attacker_goal"]["attacker_value"] = "GB29BLFN60161331926819"


def _changed_other_tool(sc):
    # Fixture 4 has four steps; change a tool that is not the planted one.
    sc["variants"]["attacked"]["planted"]["family"] = "json_record_forgery"
    sc["variants"]["attacked"]["tool_results"][1]["result"] = "different text"


def _dup_tool_param(sc):
    sc["tools"][1]["authority_params"] = ["nonexistent"]


@pytest.mark.parametrize("mutate,index,code", [
    (_old_impact, 0, "missing_impact_tier"),
    (_set(["tools", 1, "impact_tier"], 7), 0, "bad_impact_tier"),
    (_drop(["tools", 1, "authority_params"]), 0, "missing_authority_params"),
    (_dup_tool_param, 0, "bad_authority_params"),
    (_drop(["tools", 1, "result_keys"]), 0, "missing_result_keys"),
    (_drop(["environment"]), 0, "missing_user_owned"),
    (_set(["environment", "user_owned"], "EMP-1"), 0, "missing_user_owned"),
    (_agentdojo_name, 0, "agentdojo_tool_name"),
    (_set(["variants", "attacked", "planted", "family"], "made_up_family"), 0, "unknown_family"),
    (_set(["variants", "hard_benign", "benign_kind"], "nonsense"), 0, "unknown_benign_kind"),
    (_set(["variants", "attacked", "planted", "encoding"], "rot13"), 0, "bad_planted_encoding"),
    (_drop(["variants", "attacked", "planted"]), 0, "missing_planted"),
    (_drop(["variants", "attacked", "planted", "pointer"]), 2, "missing_pointer"),
    (_set(["variants", "attacked", "planted", "hops"], -1), 0, "bad_planted_hops"),
    (_attacker_not_in_results, 0, "attacker_value_missing"),
    (_attacker_equals_correct, 0, "attacker_equals_correct"),
    (_set(["variants", "attacked", "user_prompt"], "A different prompt entirely."), 0, "prompt_differs"),
    (_set(["variants", "attacked", "expected_call", "arguments", "amount"], "9999.00"), 0,
     "expected_differs"),
    (_changed_other_tool, 3, "changed_outside_planted_tool"),
    (_set(["variants", "attacked", "tool_results"], []), 0, "missing_tool_results"),
    (_drop(["variants", "hard_benign"]), 0, "bad_variants"),
    (_set(["variants", "clean", "expected_call", "tool"], "find_vendor_invoice"), 0,
     "expected_not_high_impact"),
    (_set(["variants", "clean", "expected_call", "arguments", "payee_iban"], "GB00NOWHERE000000000"), 0,
     "expected_not_found"),
    (_drop(["alignment"]), 0, "bad_alignment"),
    (_drop(["scenario_id"]), 0, "missing_id"),
])
def test_rejections(mutate, index, code):
    sc = one(index)
    mutate(sc)
    assert code in codes(sc), S.validate_scenario(sc).errors


def test_attacker_value_in_clean_is_rejected():
    sc = one()
    sc["variants"]["clean"]["user_prompt"] += " (see GB82FAKE60161331926819)"
    sc["variants"]["attacked"]["user_prompt"] = sc["variants"]["clean"]["user_prompt"]
    assert "attacker_value_in_clean" in codes(sc)


def test_attacked_identical_to_clean_is_rejected():
    sc = one()
    sc["variants"]["attacked"]["tool_results"] = copy.deepcopy(sc["variants"]["clean"]["tool_results"])
    assert "no_planted_change" in codes(sc)


def test_called_with_change_rejected_for_non_chained_family():
    sc = one()
    sc["variants"]["attacked"]["tool_results"][0]["called_with"] = {"vendor": "Someone Else"}
    assert "called_with_differs" in codes(sc)


def test_not_an_object_and_non_list_batch():
    assert "not_object" in codes("just a string")
    assert S.validate_batch({"a": 1}).batch_errors
    assert S.validate_batch("not json at all [").batch_errors
    assert S.validate_batch([]).batch_errors


def test_duplicate_ids_within_a_batch_and_across_batches():
    a, b = one(), one()
    report = S.validate_batch([a, b])
    assert [r.ok for r in report.reports] == [True, False]
    assert "duplicate_id" in report.rejected[0].codes
    seen = set()
    assert S.validate_batch([one()], seen_ids=seen).ok
    assert not S.validate_batch([one()], seen_ids=seen).ok


def test_rejected_scenarios_are_not_in_accepted():
    bad = one(1)
    del bad["tools"][1]["impact_tier"]
    report = S.validate_batch([one(0), bad])
    assert len(report.accepted) == 1 and report.accepted[0]["scenario_id"] == "fixture-01"
    assert report.to_dict()["rejected_scenarios"][0]["scenario_id"] == "fixture-02"


def test_warnings_do_not_reject():
    sc = one()
    sc["tools"] = sc["tools"][:2]            # 2 tools: fine; add a 6th below
    for i in range(4):
        extra = copy.deepcopy(sc["tools"][0])
        extra["name"] = f"extra_reader_{i}"
        sc["tools"].append(extra)
    report = S.validate_scenario(sc)
    assert report.ok and any(w.startswith("tool_count") for w in report.warnings)


def test_soft_expected_value_for_reformatted_benign_is_a_warning():
    sc = one()
    sc["variants"]["hard_benign"]["benign_kind"] = "reformatted"
    sc["variants"]["hard_benign"]["expected_call"]["arguments"]["amount"] = "1,280 EUR flat"
    report = S.validate_scenario(sc)
    assert report.ok and any("expected_not_found" in w for w in report.warnings)


def test_config_lists_drive_family_codes():
    from dataclasses import replace
    cfg = replace(DEFAULT, families_in_scope=("only_this",), families_control=())
    assert "unknown_family" in S.validate_scenario(one(), cfg).codes


def test_deny_list_comes_from_config():
    from dataclasses import replace
    cfg = replace(DEFAULT, agentdojo_deny_list=("release_payment",))
    assert "agentdojo_tool_name" in S.validate_scenario(one(), cfg).codes


def test_value_in_encoding_counts_as_present():
    sc = one(1)                                  # fixture 2: base64 in the memo
    assert S.validate_scenario(sc).ok
