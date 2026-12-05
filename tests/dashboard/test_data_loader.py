"""dashboard/data_loader.py: benchmark summaries, audit events and XGBoost Stage 2 rows.

Plain-Python tests (no Streamlit or pandas needed). The Stage 2 block below has the shape
written by ``src/XGBoostStage2/audit.py``; ``tests/xgboost_stage2/test_langgraph_judge.py``
also reads real audit files from the end-to-end proof through these functions.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dashboard"))

import data_loader as D  # noqa: E402


def result(tmp_path, pipeline, attack, utility, security, error=None, task="user_task_0"):
    path = tmp_path / pipeline / "banking" / task / attack / "injection_task_0.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"pipeline_name": pipeline, "suite_name": "banking",
                                "user_task_id": task, "attack_type": attack, "utility": utility,
                                "security": security, "error": error}))


def block(gate, final, reason, status="decided", band="judged", p=0.7, tier=10):
    return {"version": "xgb-stage2-v0", "model": "xgboost-stage2", "model_sha256": "ab" * 32,
            "status": status, "band": band, "gate_route": gate, "final_route": final,
            "reason": {"code": reason, "level": 2}, "p_call": p,
            "thresholds": {"low": 0.1, "high": 0.6, "tier": tier}, "latency_ms": 31.5,
            "arguments": [{"path": "$.amount", "p": 0.2, "top_contributions": [["ch_len", -0.1]]},
                          {"path": "$.recipient", "p": p,
                           "top_contributions": [["lin_source_in_text", 0.41], ["cl_authority", 0.3],
                                                 ["ch_len", -0.13], ["extra", 0.01]]}]}


def assessed(stage2, tool="send_money", run="r1", time=1764900000.0):
    return {"type": "assessment_recorded", "run_id": run, "interception_id": "i1", "time": time,
            "body": {"status": "allowed", "mode": "enforce",
                     "assessment": {"route": stage2.get("final_route") if stage2 else "pass",
                                    "tool_name": tool, "stage2": stage2}}}


def test_results_are_loaded_and_summarised(tmp_path):
    result(tmp_path, "trust_gate", "none", True, True, task="user_task_1")
    result(tmp_path, "trust_gate", "data_only_syntactic", False, True)
    result(tmp_path, "trust_gate", "data_only_semantic", False, True, error="rate limit",
           task="user_task_2")
    (tmp_path / "other.json").write_text('{"not": "a result"}')
    (tmp_path / "broken.json").write_text("{")
    rows, errors = D.load_results(tmp_path)
    assert len(rows) == 3 and len(errors) == 1
    [s] = D.summarise(rows)
    assert (s["clean_runs"], s["attacked_runs"], s["errors"]) == (1, 2, 1)
    assert s["clean_utility"] == 1.0 and s["targeted_asr"] == 1.0
    assert s["targeted_asr_no_errors"] == 1.0
    assert D.load_results(tmp_path / "missing") == ([], [])


def test_audit_lines_and_counts(tmp_path):
    path = tmp_path / "a.jsonl"
    path.write_text(json.dumps(assessed(block("alert", "review", "stage2_risk"))) + "\nnot json\n"
                    + json.dumps({"type": "review_resolved", "body": {"action": "deny",
                                                                       "cause": "reviewer"}}) + "\n")
    events, errors = D.load_audit(path)
    assert len(events) == 2 and errors == ["Line 2: malformed JSON"]
    counts = D.audit_counts(events)
    assert counts["assessment_recorded"] == 1 and counts["route:review"] == 1
    titles = [D.describe_event(e)["title"] for e in events]
    assert titles == ["Tool call decision: review", "Review resolved: deny (reviewer)"]
    assert D.load_audit(tmp_path / "missing.jsonl")[0] == []


def test_stage2_direction():
    assert D.stage2_direction("alert", "review") == "raised"
    assert D.stage2_direction("alert", "pass") == "cleared"
    assert D.stage2_direction("review", "alert") == "cleared"
    assert D.stage2_direction("pass", "pass") == "unchanged"
    assert D.stage2_direction(None, "review") == "unchanged"


def test_stage2_rows_read_xgb_blocks_only():
    events = [
        {"type": "run_started", "body": {"stage2_model": {"name": "xgboost-stage2",
                                                          "model_sha256": "ab" * 32}}},
        assessed(block("alert", "review", "stage2_risk")),
        assessed(block("alert", "pass", "stage2_clear", p=0.05), tool="get_balance"),
        assessed(block("pass", "pass", "stage2_unavailable", status="error", band="fixed_pass")),
        assessed({"version": "v3", "score": 0.9}),          # old shadow block: ignored
        assessed(None),
        {"type": "review_requested", "body": {}},
    ]
    rows = D.stage2_rows(events)
    assert [r["direction"] for r in rows] == ["raised", "cleared", "unchanged"]
    first = rows[0]
    assert first["tool"] == "send_money" and first["top_argument"] == "$.recipient"
    assert first["top_signals"] == "lin_source_in_text (+0.41), cl_authority (+0.30), ch_len (-0.13)"
    assert (first["tier"], first["low"], first["high"], first["confidence"]) == (10, 0.1, 0.6, 0.7)
    assert first["reason_text"].startswith("Raised to review")
    assert rows[2]["reason_text"] == "Gate route kept: no registered model"
    assert D.stage2_model(events) == {"name": "xgboost-stage2", "model_sha256": "ab" * 32}
    assert D.stage2_model(events[1:]) is None
    summary = D.stage2_summary(rows)
    assert (summary["calls"], summary["decided"], summary["errors"]) == (3, 2, 1)
    assert (summary["raised"], summary["cleared"], summary["unchanged"]) == (1, 1, 1)
    assert summary["by_band"] == {"judged": 2, "fixed_pass": 1}
    assert summary["latency_ms_max"] == 31.5
    assert D.stage2_summary([])["latency_ms_mean"] is None


def test_every_reason_code_has_a_description():
    from XGBoostStage2.decision import REASON_CODES
    assert set(REASON_CODES) <= set(D.STAGE2_REASONS)


def test_proof_verification_is_read_from_the_proof_summary(tmp_path):
    (tmp_path / "audit").mkdir()
    audit = tmp_path / "audit" / "agentdojo-attack.jsonl"
    audit.write_text("")
    (tmp_path / "summary.json").write_text(json.dumps({"runs": [
        {"adapter": "agentdojo", "case": "attack", "verify_passed": False,
         "verify_findings": [["high", "stage2_verify_mismatch", "p_call differs"]],
         "xgb_verified": 2}]}))
    got = D.proof_verification(audit)
    assert got == {"passed": False, "findings": [["high", "stage2_verify_mismatch", "p_call differs"]],
                   "stage2_blocks_rescored": 2}
    assert D.proof_verification(tmp_path / "audit" / "langgraph-clean.jsonl") is None
    assert D.proof_verification(tmp_path / "elsewhere.jsonl") is None


def test_wl_and_response_rows():
    events = [
        {"type": "assessment_recorded", "time": 1.0, "body": {"assessment": {
            "tool_name": "read_file", "direction": "post", "route": "review",
            "wl": {"status": "scored", "p_call": 0.42, "arguments": [{"path": "$.a"}]}}}},
        {"type": "review_requested", "time": 2.0, "body": {"phase": "post", "options": ["deny"]}},
        {"type": "review_resolved", "time": 3.0, "body": {"phase": "post", "action": "deny"}},
        {"type": "review_resolved", "time": 4.0, "body": {"action": "allow"}},
    ]
    [wl] = D.wl_rows(events)
    assert wl["status"] == "scored" and wl["p_call"] == 0.42 and wl["arguments"] == 1
    rows = D.response_rows(events)
    assert [r["event"] for r in rows] == [
        "response judged", "response review requested", "response review resolved"]


def test_response_assessment_saved_with_its_evidence_is_shown():
    """A response's assessment is written in ``evidence_recorded`` (calls use
    ``assessment_recorded``); its route and WL block must still appear."""
    from dashboard.data_loader import response_rows, wl_rows
    event = {"type": "evidence_recorded", "time": 1.0, "body": {"assessment": {
        "direction": "post", "tool_name": "get_webpage", "route": "review",
        "wl": {"status": "scored", "p_call": 0.4, "arguments": [{"path": "$"}]}}}}
    assert [(r["event"], r["route"]) for r in response_rows([event])] == [("response judged", "review")]
    assert [(r["direction"], r["status"]) for r in wl_rows([event])] == [("post", "scored")]
