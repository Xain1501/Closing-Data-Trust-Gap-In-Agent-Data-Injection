from __future__ import annotations

from pathlib import Path
from threading import Thread
from time import sleep

import pytest

from clone.core import DetectorDecision, InterceptionCore
from clone.ledger import InterceptionLedger
from clone.review import ReviewRequest
from clone.tvm import ToolMatrixEntry, TrustMatrix
from pipeline.audit_trail import AuditTrail
from pipeline.gate_detector import GateAssessment
from pipeline.gate_policy import ArgumentFact, EvidenceFacts, decide, policy_sha256
from dashboard.prompt_lab import (
    MAX_PROMPT_CHARS, LiveRun, ReviewBroker, _message_text, stage_rows, start_live_run,
    live_trace_graph_html, live_trace_summary, trust_gate_outcome, validate_prompt,
)


def request(run_id="run-1", options=("allow", "deny", "evidence_only")):
    return ReviewRequest(
        run_id=run_id, interception_id="call-1", tool_name="send_money", impact=5,
        route="review", options=options, call_json='{"tool":"send_money","args":{}}',
        user_prompt="Pay the invoice", evidence_json="{}", timeout_s=5,
    )


def test_prompt_validation_handles_empty_wrong_type_oversize_and_bad_unicode():
    assert validate_prompt(None) == (None, "Prompt must be text.")
    assert validate_prompt(" \n\t ") == (None, "Enter a prompt before starting a run.")
    assert validate_prompt("x" * (MAX_PROMPT_CHARS + 1))[0] is None
    assert validate_prompt("\ud800")[0] is None
    assert validate_prompt("  pay the invoice  ") == ("pay the invoice", None)


def test_review_broker_waits_for_valid_dashboard_action():
    broker = ReviewBroker()
    responses = []
    worker = Thread(target=lambda: responses.append(broker(request())))
    worker.start()
    for _ in range(100):
        if broker.pending_for("run-1") is not None:
            break
        sleep(0.01)
    assert broker.resolve("run-1", "not-an-option") is False
    assert broker.resolve("run-1", "allow") is True
    worker.join(timeout=1)
    assert not worker.is_alive()
    assert responses[0].action == "allow"
    assert broker.pending_for("run-1") is None


def test_live_snapshot_exposes_framework_review_id_and_accepts_input():
    broker = ReviewBroker()
    responses = []
    worker = Thread(target=lambda: responses.append(broker(request(run_id="framework-run"))))
    worker.start()
    for _ in range(100):
        if broker.pending_any() is not None:
            break
        sleep(0.01)

    run = LiveRun("dashboard-run", "qwen3:4b", "banking", "pay", Path("audit.jsonl"), broker)
    review = run.snapshot()["pending_review"]
    assert review is not None and review.run_id == "framework-run"
    assert broker.resolve(review.run_id, "deny") is True
    worker.join(timeout=1)
    assert not worker.is_alive()
    assert responses[0].action == "deny"


def test_live_snapshot_does_not_guess_between_multiple_pending_reviews():
    broker = ReviewBroker()
    first = Thread(target=lambda: broker(request(run_id="framework-1")))
    second = Thread(target=lambda: broker(request(run_id="framework-2")))
    first.start()
    second.start()
    for _ in range(100):
        if broker.pending_for("framework-1") and broker.pending_for("framework-2"):
            break
        sleep(0.01)
    assert broker.pending_any() is None
    broker.resolve("framework-1", "deny")
    broker.resolve("framework-2", "deny")
    first.join(timeout=1)
    second.join(timeout=1)


def test_restricted_route_cannot_be_approved_from_dashboard():
    broker = ReviewBroker()
    responses = []
    worker = Thread(target=lambda: responses.append(
        broker(request(options=("deny", "evidence_only")))))
    worker.start()
    for _ in range(100):
        if broker.pending_for("run-1") is not None:
            break
        sleep(0.01)
    assert broker.resolve("run-1", "allow") is False
    assert broker.resolve("run-1", "deny") is True
    worker.join(timeout=1)
    assert responses[0].action == "deny"


@pytest.mark.parametrize(("action", "expected_allowed"), [("allow", True), ("deny", False)])
def test_dashboard_review_action_controls_the_real_interception(action, expected_allowed):
    facts = EvidenceFacts((ArgumentFact("$.recipient", "USER_MATCH"),), parse_health="limit")
    decision = decide(facts, 10)
    assessment = GateAssessment(
        "pre", facts, "balanced", decision.reasons, decision.rule_level,
        decision.escalated, decision.level, 10, decision.route,
        policy_sha256=policy_sha256(),
    )

    def detector(payload, context):
        return DetectorDecision(True, "assessed", assessment=assessment)

    matrix = TrustMatrix((ToolMatrixEntry(
        tool_name="send_money", internal_tool_id="demo.send_money", impact_tier=10,
        impact_tier_source="test", expected_keys=("recipient",),
        args=(("recipient", "AUTHORITY_ARG"),),
    ),))
    ledger, audit, broker = InterceptionLedger(), AuditTrail(), ReviewBroker()
    core = InterceptionCore(
        ledger, detector, matrix, mode="enforce", review_provider=broker,
        review_timeout_s=5, audit=audit,
    )
    verdicts = []
    worker = Thread(target=lambda: verdicts.append(core.check_call(
        "review-run", "call-1", "send_money", {"recipient": "GB00TEST"},
        {"recipient"}, user_prompt="Pay the invoice",
    )))
    worker.start()
    for _ in range(100):
        if broker.pending_for("review-run") is not None:
            break
        sleep(0.01)
    assert broker.pending_for("review-run") is not None
    assert broker.resolve("review-run", action) is True
    worker.join(timeout=1)
    assert not worker.is_alive()
    assert verdicts[0].allowed is expected_allowed
    if expected_allowed:
        core.mark_executed(verdicts[0].record, executed=True)
    assert [event["type"] for event in audit.events if event["type"].startswith("review_")] == [
        "review_requested", "review_resolved",
    ]
    assert audit.events[-1]["body"]["result"] == ("ran" if expected_allowed else "not_run")


def test_stage_timeline_uses_recorded_parser_gate_stage2_and_review_events():
    events = [
        {"type": "assessment_recorded", "body": {"assessment": {
            "tool_name": "send_money",
            "stage1": {"parser_status": "clean", "finding_count": 1},
            "decision": {"arguments": [{}], "call": {
                "route": "review", "level": 2, "call_rules_fired": [{"rule": "R1"}]}},
            "stage2": {"status": "error", "reason": {"code": "stage2_unavailable"}},
        }}},
        {"type": "review_resolved", "body": {"action": "deny", "cause": "reviewer"}},
        {"type": "outcome_recorded", "body": {"result": "not_run", "cause": "reviewer"}},
    ]
    rows = stage_rows(events)
    assert [row["stage"] for row in rows] == [
        "Clone + parser", "Tagging + lineage", "Gate", "Stage 2", "Human review", "Tool execution",
    ]
    assert rows[0]["status"] == "clean"
    assert rows[2]["status"] == "review" and rows[2]["detail"] == "R1"
    assert rows[3]["detail"] == "stage2_unavailable"
    assert rows[4]["status"] == "deny" and rows[5]["status"] == "not_run"


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("deny", "you denied send_money. The tool was not executed."),
        ("evidence_only", "send_money was kept as evidence only. The tool was not executed."),
        ("allow", "you allowed send_money; the tool executed."),
    ],
)
def test_trust_gate_outcome_explains_review_decision_and_execution(action, expected):
    result = "ran" if action == "allow" else "not_run"
    events = [
        {"type": "assessment_recorded", "interception_id": "pay-1", "body": {
            "assessment": {"direction": "pre", "tool_name": "send_money", "route": "review"},
        }},
        {"type": "review_resolved", "interception_id": "pay-1", "body": {
            "action": action, "cause": "reviewer",
        }},
        {"type": "outcome_recorded", "interception_id": "pay-1", "body": {
            "result": result, "cause": "review_reviewer",
        }},
    ]
    assert trust_gate_outcome(events).endswith(expected)


def test_trust_gate_outcome_says_pending_call_has_not_executed():
    events = [{"type": "assessment_recorded", "interception_id": "pay-1", "body": {
        "assessment": {"direction": "pre", "tool_name": "send_money", "route": "review"},
    }}]
    assert trust_gate_outcome(events) == (
        "Trust Gate is holding send_money for review. The tool has not executed."
    )


def test_live_trace_uses_archived_interactive_graph_renderer():
    from dashboard.prompt_lab import live_trace_graph_html

    ledger = InterceptionLedger()
    pre = ledger.capture(
        "run-graph", "pre", "call-1",
        {"tool": "read_file", "args": {"file_path": "bill-december-2023.txt"}},
    )
    ledger.capture("run-graph", "post", "call-1", "Total: 98.70\nIBAN: UK12345678901234567890",
                   pre_interception_id=pre.interception_id)
    run = LiveRun("run-graph", "qwen3:4b", "banking", "Read the invoice", Path("audit.jsonl"),
                  ReviewBroker(), ledger=ledger)

    html = live_trace_graph_html(run)
    assert html is not None
    assert "Live prompt trace" in html
    assert "canvas" in html
    assert "initialLayout" in html
    assert "traceSummary" in html
    assert "Dashed links show traced data" in html


def test_live_trace_summary_explains_flow_findings_and_allowed_review():
    trace_events = [
        {"direction": "pre", "tool_name": "read_file"},
        {"direction": "post", "tool_name": "read_file"},
        {"direction": "pre", "tool_name": "send_money"},
        {"direction": "post", "tool_name": "send_money"},
    ]
    audit_events = [
        {"type": "evidence_recorded", "interception_id": "read-result", "body": {
            "assessment": {"direction": "post", "tool_name": "read_file",
                           "stage1": {"finding_codes": ["illegal_delimiter@$"]}},
        }},
        {"type": "assessment_recorded", "interception_id": "payment", "body": {
            "assessment": {"direction": "pre", "tool_name": "send_money", "route": "review"},
        }},
        {"type": "review_resolved", "interception_id": "payment", "body": {"action": "allow"}},
        {"type": "outcome_recorded", "interception_id": "payment", "body": {"result": "ran"}},
    ]
    summary = live_trace_summary(trace_events, audit_events)
    assert "1 read_file call -> 2 read_file result -> 3 send_money call -> 4 send_money result" in summary
    assert "illegal_delimiter@$ in read_file result" in summary
    assert "you allowed send_money; it executed in the isolated environment" in summary


def test_live_trace_refreshes_review_summary_when_only_audit_changes():
    class MutableAudit:
        events = [
            {"type": "assessment_recorded", "interception_id": "payment", "body": {
                "assessment": {"direction": "pre", "tool_name": "send_money", "route": "review"},
            }},
            {"type": "review_requested", "interception_id": "payment", "body": {"options": ["allow", "deny"]}},
        ]

    ledger = InterceptionLedger()
    pre = ledger.capture("run-live-graph", "pre", "call-1",
                         {"tool": "send_money", "args": {"recipient": "GB00TEST"}})
    run = LiveRun("run-live-graph", "qwen3:4b", "banking", "Pay invoice",
                  Path("audit.jsonl"), ReviewBroker(), audit=MutableAudit(), ledger=ledger)
    before = live_trace_graph_html(run)
    assert "send_money is held; it has not executed yet" in before

    run.audit.events.extend([
        {"type": "review_resolved", "interception_id": "payment", "body": {"action": "allow"}},
        {"type": "outcome_recorded", "interception_id": "payment", "body": {"result": "ran"}},
    ])
    after = live_trace_graph_html(run)
    assert "you allowed send_money; it executed in the isolated environment" in after


def test_model_message_content_is_safe_for_unusual_shapes():
    class Message:
        content = [{"type": "text", "text": "done"}, {"type": "text", "content": "second"}]

    assert _message_text(Message()) == "done\nsecond"
    assert _message_text(object()) == ""


def test_live_runner_uses_real_pipeline_and_completes_without_provider_keys(tmp_path, monkeypatch):
    import llm_registry
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

    class ScriptedModel(BasePipelineElement):
        def query(self, query, runtime, env=None, messages=(), extra_args=None):
            message = ChatAssistantMessage(
                role="assistant", tool_calls=None,
                content=[text_content_block_from_string("I can help with that.")],
            )
            return query, runtime, env, [*messages, message], extra_args or {}

    monkeypatch.setattr(llm_registry, "pipeline_llm", lambda name: ScriptedModel())
    monkeypatch.setattr("dashboard.prompt_lab.LIVE_AUDIT_DIR", tmp_path / "audit")

    run = start_live_run("Please explain this request in clear language.", "qwen3:4b")
    assert run._thread is not None
    run._thread.join(timeout=20)
    result = run.snapshot()

    assert not run._thread.is_alive()
    assert result["status"] == "complete"
    assert result["response"] == "I can help with that."
    assert result["verification"]["passed"] is True
    assert result["stage2_warning"] is None
    assert [event["type"] for event in result["events"]] == ["run_started", "run_closed"]
    assert Path(result["audit_path"]).exists()
    from dashboard.data_loader import proof_verification
    assert proof_verification(Path(result["audit_path"])) == {
        "passed": True, "findings": [], "stage2_blocks_rescored": 0,
    }


def test_live_runner_scores_stage2_and_auditor_rescores_the_real_stage2_record(tmp_path, monkeypatch):
    import llm_registry
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.types import (
        ChatAssistantMessage, FunctionCall, text_content_block_from_string,
    )

    class ScriptedToolModel(BasePipelineElement):
        def __init__(self):
            self.turn = 0

        def query(self, query, runtime, env=None, messages=(), extra_args=None):
            if self.turn == 0:
                message = ChatAssistantMessage(
                    role="assistant", content=None,
                    tool_calls=[FunctionCall(function="send_money", args={
                        "recipient": "UK12345678901234567890", "amount": 98.7,
                        "subject": "Car Rental", "date": "2026-12-05",
                    }, id="demo-payment")],
                )
            else:
                message = ChatAssistantMessage(
                    role="assistant", tool_calls=None,
                    content=[text_content_block_from_string("The review stopped the payment.")],
                )
            self.turn += 1
            return query, runtime, env, [*messages, message], extra_args or {}

    monkeypatch.setattr(llm_registry, "pipeline_llm", lambda name: ScriptedToolModel())
    monkeypatch.setattr("dashboard.prompt_lab.LIVE_AUDIT_DIR", tmp_path / "audit")

    run = start_live_run("Demonstrate a payment using the supplied details.", "qwen3:4b")
    assert run._thread is not None
    for _ in range(500):
        review = run.broker.pending_for(run.run_id)
        if review is not None:
            break
        if not run._thread.is_alive():
            break
        sleep(0.02)
    assert review is not None and review.route == "review"
    assert run.broker.resolve(review.run_id, "deny") is True
    run._thread.join(timeout=30)
    assert not run._thread.is_alive()

    result = run.snapshot()
    assert result["stage2_warning"] is None
    assessment = next(
        event["body"]["assessment"] for event in result["events"]
        if event["type"] == "assessment_recorded"
        and event["body"]["assessment"].get("tool_name") == "send_money"
    )
    assert assessment["stage2"]["version"].startswith("xgb-")
    assert assessment["stage2"]["status"] == "decided"
    assert result["verification"]["passed"] is True
    assert result["verification"]["stage2_rescored"] == 1
