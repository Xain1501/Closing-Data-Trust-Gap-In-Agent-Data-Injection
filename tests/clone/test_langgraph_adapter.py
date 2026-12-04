from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from langchain_core.tools import StructuredTool
from pydantic import BaseModel

from clone.adapters.langgraph import TrustGateToolWrapper
from clone.adapters.langgraph_agent import _ask_answer_reviewer, wrap_langgraph_agent
from agentdojo.agents.base_agent import LangGraphAgent


class Args(BaseModel):
    value: str


def _tool(counter):
    def run(value: str) -> str:
        counter.append(value)
        return '{"ok": true}'

    return StructuredTool.from_function(run, name="lookup", description="lookup", args_schema=Args)


class _Core:
    def __init__(self, *, allowed=True, execute_allowed=True, result_allowed=True, error=None):
        self.allowed, self.execute_allowed, self.result_allowed = allowed, execute_allowed, result_allowed
        self.error = error
        self.calls = []
        self.record = SimpleNamespace(interception_id="interception-1")

    def check_call(self, *args, **kwargs):
        self.calls.append(("call", args, kwargs))
        return SimpleNamespace(allowed=self.allowed, record=self.record if self.allowed else self.record,
                               denial_text="denied")

    def check_execution(self, *args, **kwargs):
        self.calls.append(("execution", args, kwargs))
        return SimpleNamespace(allowed=self.execute_allowed, record=self.record, denial_text="changed")

    def mark_executed(self, *args):
        self.calls.append(("executed", args))

    def mark_failed(self, *args):
        self.calls.append(("failed", args))

    def check_result(self, *args, **kwargs):
        self.calls.append(("result", args, kwargs))
        return SimpleNamespace(allowed=self.result_allowed, denial_text="result denied")

    def begin_run(self, run_id):
        self.calls.append(("begin", run_id))

    def end_run(self, run_id, error=None):
        self.calls.append(("end", run_id, error))


def test_off_mode_returns_agent_unchanged_and_tools_keep_schema():
    graph = object()
    agent = LangGraphAgent("base", graph, lambda tools: graph, "fake")
    assert wrap_langgraph_agent(agent, mode="off") is agent

    counter = []
    wrapper = TrustGateToolWrapper(_Core(), None)
    wrapped = wrapper.wrap_tools([_tool(counter)])
    assert wrapped[0].name == "lookup"
    assert wrapped[0].description == "lookup"
    assert wrapped[0].args_schema is not None
    assert wrapped[0].args_schema.model_fields.keys() == {"value"}
    wrapper.start_run("prompt")
    assert wrapped[0].invoke({"value": "x"}) == '{"ok": true}'
    assert counter == ["x"]


@pytest.mark.parametrize("allowed,execution,expected", [(False, True, "denied"), (True, False, "changed")])
def test_blocked_call_never_runs_tool(allowed, execution, expected):
    calls = []
    core = _Core(allowed=allowed, execute_allowed=execution)
    wrapper = TrustGateToolWrapper(core, None)
    tool = wrapper.wrap_tools([_tool(calls)])[0]
    wrapper.start_run("prompt")
    assert tool.invoke({"value": "x"}) == expected
    assert calls == []


def test_result_denial_is_returned_to_model():
    core = _Core(result_allowed=False)
    wrapper = TrustGateToolWrapper(core, None)
    tool = wrapper.wrap_tools([_tool([])])[0]
    wrapper.start_run("prompt")
    assert tool.invoke({"value": "x"}) == "result denied"
    result_call = next(call for call in core.calls if call[0] == "result")
    assert result_call[2]["result_format"] == "json"
    assert result_call[2]["raw_result"] == {"ok": True}


def test_exception_closes_record_and_end_run_is_idempotent():
    def fail(value: str) -> str:
        raise ValueError("failure")

    tool = StructuredTool.from_function(fail, name="fail", description="fail", args_schema=Args)
    core = _Core()
    detector = Mock()
    wrapper = TrustGateToolWrapper(core, detector)
    wrapped = wrapper.wrap_tools([tool])[0]
    run_id = wrapper.start_run("prompt")
    with pytest.raises(ValueError):
        wrapped.invoke({"value": "x"})
    assert [call[0] for call in core.calls][-2:] == ["executed", "failed"]
    wrapper.end_run()
    wrapper.end_run()
    assert [call for call in core.calls if call[0] == "end"] == [("end", run_id, None)]
    detector.end_run.assert_called_once_with(run_id)


def test_start_run_starts_audit_even_when_no_tool_is_called():
    core = _Core()
    wrapper = TrustGateToolWrapper(core, None)
    run_id = wrapper.start_run("prompt")
    wrapper.end_run()
    assert ("begin", run_id) in core.calls
    assert ("end", run_id, None) in core.calls


def test_langgraph_answer_review_uses_core_reviewer_and_audit_events():
    class Audit:
        def __init__(self):
            self.events = []

        def record(self, event, run_id, review_id, body):
            self.events.append((event, run_id, review_id, body))

    from clone.review import LoggingReviewer

    audit = Audit()
    reviewer = LoggingReviewer("allow")
    core = SimpleNamespace(review_timeout_s=1, review_provider=reviewer)
    stored = SimpleNamespace(source_interception_id="call-1", source_path="$.review")
    result = _ask_answer_reviewer(
        core, audit, "run-1", "untrusted answer", [(stored, ("field_flag",))],
        SimpleNamespace(user_prompt="prompt"),
    )
    assert result["action"] == "allow"
    assert [event[0] for event in audit.events] == ["review_requested", "review_resolved"]
    assert audit.events[0][2] == audit.events[1][2] == "answer:run-1"
    assert reviewer.requests[0].tool_name == "final_answer"


def test_langgraph_answer_review_fails_closed_if_request_cannot_be_audited():
    class BrokenAudit:
        def record(self, *_args, **_kwargs):
            raise OSError("audit unavailable")

        def mark_incomplete(self, _run_id):
            pass

    from clone.review import LoggingReviewer

    reviewer = LoggingReviewer("allow")
    core = SimpleNamespace(review_timeout_s=1, review_provider=reviewer)
    stored = SimpleNamespace(source_interception_id="call-1", source_path="$.review")
    result = _ask_answer_reviewer(
        core, BrokenAudit(), "run-1", "untrusted answer", [(stored, ("field_flag",))], None,
    )
    assert result["action"] == "deny"
    assert result["cause"] == "audit_unavailable"
    assert reviewer.requests == []
