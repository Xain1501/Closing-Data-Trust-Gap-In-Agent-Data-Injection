from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.agents.agent_loader import AgentLoader
from agentdojo.agents.base_agent import PipelineAgent

from agents.trust_gate.pipeline import create_agent
from clone.interceptor import TrustVerificationToolsExecutor
from pipeline.answer_check import AnswerCheck
from pipeline.audit_trail import AuditTrail
from pipeline.audit_verify import verify_audit
from pipeline.factory import TrustAgentPipeline, build_trust_pipeline
from pipeline.gate_detector import GateDetector


class _NoopLLM(BasePipelineElement):
    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        return query, runtime, env, messages, extra_args or {}


def test_trust_gate_agent_uses_the_shared_pipeline_builder_without_model_credentials():
    pipeline = create_agent(model=_NoopLLM(), stage2_model=None)

    assert isinstance(pipeline, AgentPipeline)
    loops = [element for element in pipeline.elements if isinstance(element, ToolsExecutionLoop)]
    assert len(loops) == 1
    loop = loops[0]
    assert any(isinstance(element, AnswerCheck) for element in pipeline.elements[pipeline.elements.index(loop) + 1:])
    assert isinstance(loop.elements[0], TrustVerificationToolsExecutor)
    # without Stage 2 the clone calls the WL stage, which wraps the gate (records only)
    detector = loop.elements[0].detector
    assert type(detector).__name__ == "WLDetector" and isinstance(detector.gate, GateDetector)


def test_agentdojo_loader_discovers_the_registered_trust_gate():
    loaded = AgentLoader().load_agent("trust_gate", model=_NoopLLM(), stage2_model=None)

    assert isinstance(loaded, PipelineAgent)
    assert loaded.name == "trust_gate"
    elements = loaded.get_pipeline().elements
    loop_at = [i for i, element in enumerate(elements) if isinstance(element, ToolsExecutionLoop)]
    assert len(loop_at) == 1
    assert any(isinstance(element, AnswerCheck) for element in elements[loop_at[0] + 1:])


class _AnswerLLM(BasePipelineElement):
    """Answers at once, with no tool call."""

    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        from agentdojo.types import text_content_block_from_string
        reply = {"role": "assistant", "content": [text_content_block_from_string("Done.")], "tool_calls": None}
        return query, runtime, env, [*messages, reply], extra_args or {}


class _BrokenLLM(BasePipelineElement):
    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        raise RuntimeError("model API failed")


def _types(audit):
    return [event["type"] for event in audit.events]


def test_a2_a_run_with_no_tool_call_still_has_an_audit_record():
    from agentdojo.functions_runtime import FunctionsRuntime
    built = build_trust_pipeline(_AnswerLLM(), system_message="test", stage2_model=None, audit=AuditTrail())
    assert isinstance(built.pipeline, TrustAgentPipeline)
    built.pipeline.query("What is 2 + 2?", FunctionsRuntime([]), extra_args={"_clone_tvm_run_id": "r"})
    assert _types(built.audit) == ["run_started", "answer_checked", "run_closed"]
    assert built.audit.events[-1]["body"]["complete"] is True
    report = verify_audit(built.audit.events, built.ledger, expected_runs=["r"])
    assert report.passed, [f.code for f in report.findings]


def test_a2_the_pipeline_names_a_run_when_the_harness_does_not():
    from agentdojo.functions_runtime import FunctionsRuntime
    built = build_trust_pipeline(_AnswerLLM(), system_message="test", stage2_model=None, audit=AuditTrail())
    built.pipeline.query("Hi", FunctionsRuntime([]))
    assert _types(built.audit) == ["run_started", "answer_checked", "run_closed"]


def test_b2_a_model_error_closes_the_run_with_the_error():
    import pytest
    from agentdojo.functions_runtime import FunctionsRuntime
    built = build_trust_pipeline(_BrokenLLM(), system_message="test", stage2_model=None, audit=AuditTrail())
    with pytest.raises(RuntimeError):
        built.pipeline.query("Hi", FunctionsRuntime([]), extra_args={"_clone_tvm_run_id": "r"})
    closed = built.audit.events[-1]
    assert closed["type"] == "run_closed"
    assert closed["body"]["error"] == "RuntimeError" and closed["body"]["complete"] is False
    codes = {f.code for f in verify_audit(built.audit.events, built.ledger, expected_runs=["r"]).findings}
    assert "run_not_closed" not in codes and "run_incomplete" in codes


def test_c3_trust_gate_can_use_a_recorded_test_reviewer():
    from clone.review import LoggingReviewer
    default = create_agent(model=_NoopLLM(), stage2_model=None)
    assert default.executor.core.review_provider is None            # safe default: deny, "no_reviewer"
    tested = create_agent(model=_NoopLLM(), stage2_model=None, test_reviewer="deny")
    reviewer = tested.executor.core.review_provider
    assert isinstance(reviewer, LoggingReviewer) and reviewer.name == "test-reviewer-deny"
