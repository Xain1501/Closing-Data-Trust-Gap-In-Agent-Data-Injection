from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.agents.agent_loader import AgentLoader
from agentdojo.agents.base_agent import PipelineAgent

from agents.trust_gate.pipeline import create_agent
from clone.interceptor import TrustVerificationToolsExecutor
from pipeline.gate_detector import GateDetector


class _NoopLLM(BasePipelineElement):
    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        return query, runtime, env, messages, extra_args or {}


def test_trust_gate_agent_uses_the_shared_pipeline_builder_without_model_credentials():
    pipeline = create_agent(model=_NoopLLM(), stage2_model=None)

    assert isinstance(pipeline, AgentPipeline)
    loop = pipeline.elements[-1]
    assert isinstance(loop, ToolsExecutionLoop)
    assert isinstance(loop.elements[0], TrustVerificationToolsExecutor)
    assert isinstance(loop.elements[0].detector, GateDetector)


def test_agentdojo_loader_discovers_the_registered_trust_gate():
    loaded = AgentLoader().load_agent("trust_gate", model=_NoopLLM(), stage2_model=None)

    assert isinstance(loaded, PipelineAgent)
    assert loaded.name == "trust_gate"
    assert isinstance(loaded.get_pipeline().elements[-1], ToolsExecutionLoop)
