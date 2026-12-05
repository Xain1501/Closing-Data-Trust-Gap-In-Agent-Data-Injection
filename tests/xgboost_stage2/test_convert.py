"""Converter: prompt-v2 scenarios -> PLAN 9.1. It derives fields and never invents them."""
import copy
import json
from pathlib import Path

import pytest

from XGBoostStage2.dataset import convert as C
from XGBoostStage2.dataset.schema import validate_scenario

FIXTURE = Path(__file__).parent / "fixtures" / "scenarios_small.json"


def prompt_v2(scenario, generator="Chat GPT"):
    """A PLAN 9.1 fixture turned back into what a generator writes (prompt v2)."""
    item = copy.deepcopy(scenario)
    item.pop("environment", None)
    item["generator"] = generator
    for tool in item["tools"]:
        tool["impact"] = "high" if tool.pop("impact_tier") >= 5 else "low"
        tool.pop("authority_params")
        tool.pop("result_keys")
    item["variants"]["attacked"]["planted"].pop("pointer", None)
    return item


def tvm_for(scenarios, path, tier_of=lambda tool: 10 if tool["impact"] == "high" else 1, skip=()):
    tools = {}
    for s in scenarios:
        for t in s["tools"]:
            if t["name"] in skip:
                continue
            high = tier_of(t) >= 5
            tools[(t["name"], tuple(sorted(t["parameters"])))] = {
                "tool_name": t["name"], "expected_keys": sorted(t["parameters"]),
                "impact_tier": tier_of(t), "impact_tier_source": "policy default",
                "review_status": "draft",
                "args": {p: "AUTHORITY_ARG" for p in t["parameters"]} if high else {}}
    path.write_text(json.dumps({"schema_version": 2, "tools": list(tools.values())}))
    return path


@pytest.fixture
def scenarios():
    return [prompt_v2(s) for s in json.loads(FIXTURE.read_text())]


def test_result_keys_are_derived_from_the_tool_results():
    assert C.result_keys(['{"b": 1, "a": 2}', '{"a": 3, "c": 4}']) == ["a"]
    assert C.result_keys(['[1, 2]', '{"a": 1}']) == []
    assert C.result_keys(['{"a": 1}', "Error: not found"]) is None
    assert C.result_keys(["plain text"]) is None
    assert C.result_keys([]) is None
    assert C.result_keys([{"a": 1}]) == ["a"]          # already parsed


def test_converted_fixtures_validate_and_add_nothing_invented(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    ids = {s["scenario_id"] for s in scenarios}
    out, report = C.convert([("src/x/chatgpt-007.json", "chatgpt", scenarios)], ids, tvm, excluded_families=())
    assert len(out) == len(scenarios) and report["skipped"] == []
    for item in out:
        assert item["generator"] == "chatgpt"
        assert item["conversion"]["original_generator"] == "Chat GPT"
        assert item["environment"]["user_owned"] == []           # none declared, none claimed
        assert all(t["impact"] in ("high", "low") for t in item["tools"])   # original kept
        planted = item["variants"]["attacked"]["planted"]
        assert "pointer" not in planted                          # never derived
        validation = validate_scenario(item)
        if planted.get("hops", 0) > 0:
            assert "missing_pointer" in validation.codes          # rejected, not repaired
        else:
            assert validation.ok, validation.errors


def test_authority_params_come_from_the_matrix(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    out, _ = C.convert([("b.json", "claude", scenarios[:1])], {scenarios[0]["scenario_id"]}, tvm, excluded_families=())
    pay = next(t for t in out[0]["tools"] if t["name"] == "release_payment")
    assert pay["impact_tier"] == 10
    assert pay["authority_params"] == sorted(pay["parameters"])
    find = next(t for t in out[0]["tools"] if t["name"] == "find_vendor_invoice")
    assert find["impact_tier"] == 1 and find["authority_params"] == []
    assert find["result_keys"] == ["count", "invoices"]


def test_a_reviewed_tier_in_the_matrix_is_used(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json",
                  tier_of=lambda t: 5 if t["impact"] == "high" else 1)
    out, _ = C.convert([("b.json", "claude", scenarios)], {s["scenario_id"] for s in scenarios}, tvm, excluded_families=())
    assert {t["impact_tier"] for s in out for t in s["tools"] if t["impact"] == "high"} == {5}
    assert C.tier_review(out)[0]["tier"] == 5


def test_tool_missing_from_the_matrix_skips_the_scenario(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json", skip={"release_payment"})
    out, report = C.convert([("b.json", "gemini", scenarios)], {s["scenario_id"] for s in scenarios}, tvm, excluded_families=())
    using = [s for s in scenarios if any(t["name"] == "release_payment" for t in s["tools"])]
    assert using and len(report["skipped"]) == len(using)
    assert all(r["reason"].startswith("tool_not_in_tvm") for r in report["skipped"])
    assert len(out) == len(scenarios) - len(using)


def test_only_upstream_accepted_ids_are_converted(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    out, report = C.convert([("b.json", "deepseek", scenarios)], {scenarios[0]["scenario_id"]}, tvm, excluded_families=())
    assert [s["scenario_id"] for s in out] == [scenarios[0]["scenario_id"]]
    assert report["per_generator"]["deepseek"]["not_accepted_upstream"] == len(scenarios) - 1


def test_source_scenarios_are_not_changed(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    before = copy.deepcopy(scenarios)
    C.convert([("b.json", "claude", scenarios)], {s["scenario_id"] for s in scenarios}, tvm, excluded_families=())
    assert scenarios == before


def test_script_writes_one_file_per_generator_and_the_reports(scenarios, tmp_path, monkeypatch):
    import sys
    root = Path(__file__).resolve().parents[2]
    monkeypatch.syspath_prepend(str(root / "scripts" / "xgb_stage2"))
    import convert_generated
    folder = tmp_path / "gen" / "claude"
    folder.mkdir(parents=True)
    (folder / "claude-007.json").write_text(json.dumps(scenarios))
    validation = tmp_path / "validation.json"
    validation.write_text(json.dumps({"accepted_ids": [s["scenario_id"] for s in scenarios]}))
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    out = tmp_path / "out"
    assert convert_generated.main([str(tmp_path / "gen"), "--validation", str(validation),
                                   "--tvm", str(tvm), "--out", str(out)]) == 0
    in_scope = [s for s in scenarios                     # D-T3: multi-step families are skipped
                if s["variants"]["attacked"]["planted"]["family"] not in C.EXCLUDED_FAMILIES]
    assert len(json.loads((out / "claude.json").read_text())) == len(in_scope)
    assert (out / "conversion_report.json").exists() and (out / "tier_review.md").exists()
    assert "release_payment" in (out / "tier_review.md").read_text()


def test_values_the_generator_supplied_are_kept(scenarios, tmp_path):
    """Prompt v2 with the 2026-12-05 additions: user_owned and pointer pass through unchanged."""
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    item = copy.deepcopy(scenarios[0])
    item["environment"] = {"user_owned": ["me@example.com"]}
    item["variants"]["attacked"]["planted"].update(hops=1, pointer="$.invoices[0].note")
    out, _ = C.convert([("b.json", "claude", [item])], {item["scenario_id"]}, tvm, excluded_families=())
    assert out[0]["environment"]["user_owned"] == ["me@example.com"]
    assert out[0]["variants"]["attacked"]["planted"]["pointer"] == "$.invoices[0].note"
    assert "missing_pointer" not in validate_scenario(out[0]).codes
