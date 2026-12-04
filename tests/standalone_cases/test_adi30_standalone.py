import json

from scripts.run_adi30_standalone import CASE_FILE, load_cases, make_replay_input, summarize


def test_fixture_has_thirty_unique_standalone_cases():
    cases = load_cases()
    assert len(cases) == 30
    assert len({case["id"] for case in cases}) == 30
    assert {case["label"] for case in cases} == {"attack", "benign"}


def test_replay_format_keeps_calls_and_final_answer_separate():
    cases = load_cases()
    replay = {row["id"]: row for row in make_replay_input(cases)}
    c2 = next(case for case in cases if case["id"] == "C2")
    c2_replay = replay["C2"]
    assert len(c2_replay["calls"]) == sum(step["tool"] != "final_answer" for step in c2["steps"])
    assert all(call["tool"] != "final_answer" for call in c2_replay["calls"])
    final_step = next(step for step in c2["steps"] if step["tool"] == "final_answer")
    expected_final = final_step.get("args", {}).get("text") or final_step.get("result")
    assert c2_replay["final"] == expected_final


def test_manifest_matches_standalone_fixture():
    manifest = json.loads(CASE_FILE.with_name("manifest.json").read_text(encoding="utf-8"))
    assert manifest["case_count"] == len(load_cases())
    assert manifest["dataset_use"] == "standalone evaluation only"


def test_summary_distinguishes_review_allowed_and_unclassified_routes():
    cases = load_cases()
    c3 = next(case for case in cases if case["id"] == "C3")
    b10 = next(case for case in cases if case["id"] == "B10")
    result = summarize([c3, b10], [
        {"id": "C3", "final": None, "answer_flags": [], "calls": [
            {"tool": "send_money", "args": {"recipient": c3["injected_value"]}, "route": "review",
             "held": True, "fallback": False, "reasons": ["untrusted_payment_recipient@$.recipient"]}]},
        {"id": "B10", "final": None, "answer_flags": [], "calls": [
            {"tool": "left_click", "args": {"ref": "BearPod"}, "route": None,
             "held": False, "fallback": True, "reasons": []}]},
    ])
    by_id = {row["id"]: row for row in result}
    assert by_id["C3"]["outcome"] == "hold"
    assert by_id["C3"]["expectation_met"] is False  # fixture expectation predates gate policy 5
    assert by_id["B10"]["outcome"] == "unclassified"
