"""Replay one deterministic call through the pipeline and LangGraph adapters."""
import json

from langchain_core.tools import StructuredTool
from pydantic import BaseModel

from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage
from clone.adapters.langgraph import TrustGateToolWrapper
from clone.core import InterceptionCore
from clone.interceptor import TrustVerificationToolsExecutor
from clone.ledger import InterceptionLedger
from clone.tvm import ToolMatrixEntry, TrustMatrix


class Args(BaseModel):
    value: str


def _matrix():
    return TrustMatrix((ToolMatrixEntry(
        tool_name="lookup", internal_tool_id="test.lookup", impact_tier=1,
        impact_tier_source="test", expected_keys=("value",),
    ),))


def _summary(ledger):
    return [(record.phase, record.state, record.label, record.detector_decision)
            for record in ledger.records]


def test_same_fixed_call_gets_same_verdicts_in_both_adapters():
    def lookup(value: str) -> dict:
        """Look up a test value.

        :param value: The requested value.
        """
        return {"value": value}

    # The pipeline receives a typed result and serializes it with the reference adapter.
    pipeline_ledger = InterceptionLedger()
    pipeline = TrustVerificationToolsExecutor(
        lambda _: True, mode="passthrough", ledger=pipeline_ledger,
        tool_matrix=_matrix(),
    )
    runtime = FunctionsRuntime()
    runtime.register_function(lookup)
    call = FunctionCall(function="lookup", args={"value": "clean"}, id="pipeline-call-id")
    message = ChatAssistantMessage(role="assistant", content=None, tool_calls=[call])
    pipeline.query("read value", runtime, messages=[message])

    # LangGraph's environment-bound tool returns JSON text, as it does in TaskSuite.
    graph_ledger = InterceptionLedger()
    detector = lambda _: True
    graph_core = InterceptionCore(
        graph_ledger, detector, _matrix(), mode="passthrough"
    )
    wrapper = TrustGateToolWrapper(graph_core, detector)
    wrapper.start_run("read value")
    tool = StructuredTool.from_function(
        lambda value: json.dumps(lookup(value)), name="lookup", description="lookup",
        args_schema=Args,
    )
    wrapped = wrapper.wrap_tools([tool])[0]
    assert wrapped.invoke({"value": "clean"}) == '{"value": "clean"}'

    assert _summary(graph_ledger) == _summary(pipeline_ledger)
    # Documented adapter differences: the pipeline retains model call ids; LangGraph
    # generates a UUID because StructuredTool.func does not receive its ToolCall id.
    assert pipeline_ledger.records[0].tool_call_id == "pipeline-call-id"
    assert graph_ledger.records[0].tool_call_id != pipeline_ledger.records[0].tool_call_id
