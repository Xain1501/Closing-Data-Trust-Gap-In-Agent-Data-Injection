"""Smoke test: the Streamlit page renders with benchmark results and with audit files only.

Needs the dashboard packages (``dashboard/requirements.txt``); skipped where they are not
installed. Uses Streamlit's own test runner, so no browser or server is started.
"""
import json
from pathlib import Path

import pytest
from threading import Thread
from time import sleep

pytest.importorskip("pandas")
pytest.importorskip("altair")
testing = pytest.importorskip("streamlit.testing.v1")

APP = Path(__file__).resolve().parents[2] / "dashboard" / "app.py"


def test_live_review_form_submits_action_to_the_waiting_pipeline():
    from dashboard.prompt_lab import LiveRun, ReviewBroker
    from clone.review import ReviewRequest

    broker = ReviewBroker()
    responses = []
    request = ReviewRequest(
        run_id="framework-run", interception_id="call-17", tool_name="send_money",
        impact=10, route="review", options=("allow", "deny", "evidence_only"),
        call_json='{"tool":"send_money","args":{"recipient":"GB00TEST"}}',
        user_prompt="Pay the invoice", evidence_json="{}", timeout_s=120,
    )
    worker = Thread(target=lambda: responses.append(broker(request)))
    worker.start()
    for _ in range(100):
        if broker.pending_for("framework-run") is not None:
            break
        sleep(0.01)

    live_run = LiveRun("dashboard-run", "qwen3:4b", "banking", "Pay the invoice",
                       Path("audit.jsonl"), broker, status="complete")
    app = testing.AppTest.from_file(str(APP), default_timeout=60)
    app.run()
    app.session_state["live_pipeline_runs"] = {live_run.run_id: live_run}
    app.session_state["live_pipeline_selected"] = live_run.run_id
    app.run()
    assert not app.exception, app.exception
    assert app.radio[0].label == "Reviewer decision"
    app.radio[0].set_value("deny")
    app.button(key="review-dashboard-run-call-17-submit").click()
    app.run()

    worker.join(timeout=2)
    assert not worker.is_alive()
    assert responses[0].action == "deny"
    assert not app.exception, app.exception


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
        stage2_event("alert", "review", "stage2_risk"), stage2_event("alert", "pass", "stage2_clear"),
        {"type": "review_requested", "run_id": "r1", "interception_id": "i1",
         "time": 1764900001.0, "body": {"options": ["allow", "deny", "evidence_only"]}},
        {"type": "review_resolved", "run_id": "r1", "interception_id": "i1",
         "time": 1764900002.0, "body": {"action": "deny", "cause": "reviewer"}},
    ]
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
    return results, proof / "audit"


def run(results, audit):
    app = testing.AppTest.from_file(str(APP), default_timeout=60)
    app.run()
    app.text_input[0].set_value(str(results))
    app.text_input[1].set_value(str(audit))
    app.run()
    assert not app.exception, app.exception
    return app


def test_page_renders_results_and_stage2(folders):
    app = run(*folders)
    labels = {m.label: m.value for m in app.metric}
    assert "Clean utility" not in labels
    assert "Failed runs" not in labels
    page_markdown = "\n".join(item.value for item in app.markdown)
    assert "Result records" in page_markdown
    assert "Targeted ASR" in page_markdown
    assert "ASR excluding errors" in page_markdown
    assert "Calls judged" not in labels
    assert "Raised to review" not in labels
    overview = next((table.value for table in app.dataframe
                     if "Agent" in getattr(table.value, "columns", [])), None)
    assert overview is not None
    assert "Clean utility" not in overview.columns and "Failed runs" not in overview.columns
    assert not any("Clean utility" in selectbox.options for selectbox in app.selectbox)
    audit = next((table.value for table in app.dataframe
                  if "Human review" in getattr(table.value, "columns", [])), None)
    assert audit is not None and "deny" in set(audit["Human review"])
    assert "Parser findings" not in audit.columns
    assert any("Auditor check passed" in s.value for s in app.success)


def test_page_shows_the_audit_tab_without_benchmark_results(folders, tmp_path):
    _, audit = folders
    app = run(tmp_path / "no_results", audit)
    assert any("No AgentDojo result JSON files" in w.value for w in app.warning)
    assert any("Event" in getattr(table.value, "columns", []) for table in app.dataframe)
    assert "Calls judged" not in {m.label for m in app.metric}
