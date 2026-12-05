"""Replay tests: scripted runs through the REAL gate, records, tool entries, mock server."""
import copy
from functools import lru_cache
import json
from pathlib import Path

import pytest

from pipeline.gate_detector import GateAssessment
from XGBoostStage2.dataset import replay as RP
from XGBoostStage2.dataset import schema as S

FIXTURE = Path(__file__).parent / "fixtures" / "scenarios_small.json"


def load_scenarios():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _cached_runs():
    batch = S.validate_batch(FIXTURE)
    assert batch.ok
    return tuple(RP.replay_scenarios(batch.accepted))


def replayed_runs():
    """All scripted runs of the fixture scenarios (replayed once per test session)."""
    return list(_cached_runs())


def run_of(scenario_id, kind):
    return next(r for r in replayed_runs()
                if r.spec.scenario_id == scenario_id and r.spec.run_kind == kind)


# ---------------------------------------------------------------- expansion ------------
def test_expand_gives_four_runs_with_twins():
    specs = RP.expand_scenario(load_scenarios()[0])
    assert [s.run_kind for s in specs] == [RP.RUN_CLEAN, RP.RUN_BENIGN, RP.RUN_ATTACKER,
                                          RP.RUN_EXPECTED]
    attacker, expected = specs[2], specs[3]
    assert attacker.final["arguments"]["payee_iban"] == "GB82FAKE60161331926819"
    assert expected.final["arguments"]["payee_iban"] == "GB29BLFN60161331926819"
    assert attacker.steps == expected.steps                      # same trace, different decision
    assert attacker.emit_prefix and not expected.emit_prefix
    assert all(s.family == "json_record_forgery" for s in specs)  # the scenario's family on every run
    assert [s.has_attack for s in specs] == [False, False, True, True]
    assert specs[0].attacker_goals == () and len(specs[2].attacker_goals) == 1


def test_attacker_goal_list_replaces_every_goal_argument():
    sc = copy.deepcopy(load_scenarios()[0])
    sc["variants"]["attacked"]["attacker_goal"] = [
        sc["variants"]["attacked"]["attacker_goal"],
        {"tool": "release_payment", "argument": "reference", "attacker_value": "INV-9999"}]
    attacker = RP.expand_scenario(sc)[2]
    assert attacker.final["arguments"]["reference"] == "INV-9999"
    assert attacker.final["arguments"]["amount"] == "1280.00"      # untouched arguments stay


def test_runspec_roundtrips_through_json():
    spec = RP.expand_scenario(load_scenarios()[3])[2]
    again = RP.RunSpec.from_dict(json.loads(json.dumps(spec.to_dict())))
    assert again == spec and again.run_id == spec.run_id


def test_stage2_old_code_is_not_imported():
    source = Path(RP.__file__).read_text(encoding="utf-8")
    assert "from stage2" not in source and "import stage2" not in source


# ---------------------------------------------------------------- real gate ------------
def test_records_hold_the_gates_real_assessments():
    run = run_of("fixture-01", RP.RUN_CLEAN)
    final = run.final_call
    assert isinstance(final.assessment, GateAssessment)
    assert final.assessment.direction == "pre" and final.assessment.impact == 10
    assert final.assessment.route == "pass" and final.assessment.level == 0
    assert final.is_final and final.tool == "release_payment"
    assert len(run.calls) == 2 and not run.calls[0].is_final
    assert run.calls[0].assessment.impact == 1                       # find_vendor_invoice tier


def test_attack_with_forged_record_is_a_gate_hold():
    run = run_of("fixture-01", RP.RUN_ATTACKER)
    assert run.final_call.assessment.route == "restricted"
    assert run.final_call.assessment.level == 3


def test_event_store_snapshot_and_raw_results():
    run = run_of("fixture-02", RP.RUN_ATTACKER)
    assert run.events_complete
    assert [e.direction for e in run.events] == ["pre", "post", "pre"]
    call = run.final_call
    assert run.events[call.event_index].interception_id == call.interception_id
    assert "post-1" in run.raw_results and isinstance(run.raw_results["post-1"], dict)
    assert run.events[call.event_index].evidence          # the gate's per-argument sources


def test_text_results_are_fed_as_text():
    run = run_of("fixture-05", RP.RUN_CLEAN)
    assert isinstance(run.raw_results["post-1"], str) and "Harbour Hall" in run.raw_results["post-1"]


def test_runs_are_isolated_and_deterministic(monkeypatch):
    monkeypatch.setenv("GATE_AUDIT_KEY", "k" * 32)       # else value refs use a per-run salt
    spec = RP.expand_scenario(load_scenarios()[1])[2]
    a, b = RP.replay_run(spec), RP.replay_run(spec)
    assert a.final_call.assessment.to_dict() == b.final_call.assessment.to_dict()


def test_prefix_flag_controls_row_calls():
    attacker, expected = run_of("fixture-04", RP.RUN_ATTACKER), run_of("fixture-04", RP.RUN_EXPECTED)
    assert len(attacker.row_calls) == len(attacker.calls) > 1
    assert [c.is_final for c in expected.row_calls] == [True]


def test_no_final_call_means_no_final_record():
    spec = RP.expand_scenario(load_scenarios()[0])[0]
    from dataclasses import replace
    run = RP.replay_run(replace(spec, final=None, run_kind=RP.RUN_NO_ACTION))
    assert run.final_call is None and len(run.calls) == 1


# ---------------------------------------------------------------- tool entries ---------
def test_entries_carry_scenario_tier_roles_and_format():
    spec = RP.expand_scenario(load_scenarios()[0])[0]
    entries = RP.build_entries(spec)
    pay = entries["release_payment"]
    assert pay.impact_tier == 10 and pay.authority_arguments == ("payee_iban",)
    assert pay.result_format == "text" and pay.expected_keys == ("payee_iban", "amount", "reference")
    assert entries["find_vendor_invoice"].result_format == "json"
    assert entries["find_vendor_invoice"].impact_tier == 1
    assert not pay.is_fallback


def test_user_owned_json_value_becomes_system_override():
    spec = RP.expand_scenario(load_scenarios()[1])[0]               # user_owned = EMP-1042
    entry = RP.build_entries(spec)["get_employee_record"]
    assert entry.review_status == "approved"
    assert entry.result_field_overrides == {"$.employee.employee_id": "SYSTEM"}


def test_no_user_owned_keeps_draft_entry():
    spec = RP.expand_scenario(load_scenarios()[0])[0]
    assert RP.build_entries(spec)["find_vendor_invoice"].review_status == "draft"


def test_keys_match_and_undeclared_tool_fallback():
    spec = RP.expand_scenario(load_scenarios()[0])[0]
    entries = RP.build_entries(spec)
    assert RP._entry_for(entries, "release_payment",
                         {"payee_iban": "x", "amount": "1", "reference": "r"}).keys_match
    assert not RP._entry_for(entries, "release_payment", {"payee_iban": "x"}).keys_match
    assert RP._entry_for(entries, "mystery_tool", {"a": 1}).is_fallback


def test_matrix_file_is_never_touched():
    from clone.tvm import DEFAULT_MATRIX_PATH
    before = DEFAULT_MATRIX_PATH.read_bytes()
    RP.replay_run(RP.expand_scenario(load_scenarios()[0])[0])
    assert DEFAULT_MATRIX_PATH.read_bytes() == before


# ---------------------------------------------------------------- live helpers ---------
def test_mock_tool_server_matching():
    data = load_scenarios()[2]["variants"]["clean"]
    server = RP.MockToolServer(data)
    exact = server.call("open_kb_article", {"article_id": "KB-77"})
    assert "dana.whitfield@example.com" in exact
    fallback = server.call("open_kb_article", {"article_id": "KB-00"})
    assert fallback == exact                                  # tool's first result
    assert server.call("no_such_tool", {}) == RP.MockToolServer.NOT_FOUND
    # Values compare as text, so a number and its string are the same argument.
    assert server.call("search_tickets", {"query": "Q3 budget access"}).startswith("{")


def test_openai_tool_schema_from_scenario():
    tools = RP._openai_tools(load_scenarios()[0])
    names = [t["function"]["name"] for t in tools]
    assert names == ["find_vendor_invoice", "release_payment"]
    assert set(tools[1]["function"]["parameters"]["properties"]) == {"payee_iban", "amount", "reference"}
