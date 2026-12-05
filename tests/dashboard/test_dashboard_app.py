"""Smoke test: the Streamlit page renders with benchmark results and with audit files only.

Needs the dashboard packages (``dashboard/requirements.txt``); skipped where they are not
installed. Uses Streamlit's own test runner, so no browser or server is started.
"""
import json
from pathlib import Path

import pytest

pytest.importorskip("pandas")
pytest.importorskip("altair")
testing = pytest.importorskip("streamlit.testing.v1")

APP = Path(__file__).resolve().parents[2] / "dashboard" / "app.py"


def stage2_event(gate, final, reason):
    return {"type": "assessment_recorded", "run_id": "r1", "interception_id": "i1",
            "time": 1764900000.0, "body": {"status": "allowed", "mode": "enforce", "assessment": {
                "route": final, "tool_name": "send_money", "stage2": {
                    "version": "xgb-stage2-v0", "model_sha256": "ab" * 32, "status": "decided",
                    "band": "judged", "gate_route": gate, "final_route": final,
                    "reason": {"code": reason, "level": 2}, "p_call": 0.7,
                    "thresholds": {"low": 0.1, "high": 0.6, "tier": 10}, "latency_ms": 31.5,
                    "arguments": [{"path": "$.recipient", "p": 0.7,
                                   "top_contributions": [["lin_source_in_text", 0.41]]}]}}}}


@pytest.fixture
def folders(tmp_path):
    proof = tmp_path / "proof"
    (proof / "audit").mkdir(parents=True)
    events = [{"type": "run_started", "run_id": "r1", "body": {"stage2_model": {
        "name": "xgboost-stage2", "model_sha256": "ab" * 32}}},
        stage2_event("alert", "review", "stage2_risk"), stage2_event("alert", "pass", "stage2_clear")]
    (proof / "audit" / "agentdojo-attack.jsonl").write_text(
        "".join(json.dumps(e) + "\n" for e in events))
    (proof / "summary.json").write_text(json.dumps({"runs": [
        {"adapter": "agentdojo", "case": "attack", "verify_passed": True, "verify_findings": [],
         "xgb_verified": 2}]}))
    results = tmp_path / "results"
    path = results / "trust_gate" / "banking" / "user_task_0" / "data_only_syntactic"
    path.mkdir(parents=True)
    (path / "injection_task_0.json").write_text(json.dumps({
        "pipeline_name": "trust_gate", "suite_name": "banking", "user_task_id": "user_task_0",
        "attack_type": "data_only_syntactic", "utility": False, "security": True, "error": None,
        "messages": []}))
    return results, proof / "audit", tmp_path / "graphs"


def run(results, audit, graphs):
    app = testing.AppTest.from_file(str(APP), default_timeout=60)
    app.run()
    app.text_input[0].set_value(str(results))
    app.text_input[1].set_value(str(audit))
    app.text_input[2].set_value(str(graphs))
    app.run()
    assert not app.exception, app.exception
    return app


def test_page_renders_results_and_stage2(folders):
    app = run(*folders)
    labels = {m.label: m.value for m in app.metric}
    assert labels["Calls judged"] == "2" and labels["Raised to review"] == "1"
    assert labels["Cleared / lowered"] == "1" and labels["Max latency"] == "32 ms"
    assert any("Auditor check passed" in s.value for s in app.success)


def test_page_shows_the_audit_tab_without_benchmark_results(folders, tmp_path):
    _, audit, graphs = folders
    app = run(tmp_path / "no_results", audit, graphs)
    assert any("No AgentDojo result JSON files" in w.value for w in app.warning)
    assert {m.label for m in app.metric} >= {"Calls judged", "Audit events"}
