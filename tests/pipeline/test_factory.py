from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.agents.agent_loader import AgentLoader
from agentdojo.agents.base_agent import PipelineAgent

from agents.trust_gate.pipeline import create_agent
from clone.interceptor import TrustVerificationToolsExecutor
from pipeline.answer_check import AnswerCheck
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
    assert isinstance(loop.elements[0].detector, GateDetector)


def test_agentdojo_loader_discovers_the_registered_trust_gate():
    loaded = AgentLoader().load_agent("trust_gate", model=_NoopLLM(), stage2_model=None)

    assert isinstance(loaded, PipelineAgent)
    assert loaded.name == "trust_gate"
    elements = loaded.get_pipeline().elements
    loop_at = [i for i, element in enumerate(elements) if isinstance(element, ToolsExecutionLoop)]
    assert len(loop_at) == 1
    assert any(isinstance(element, AnswerCheck) for element in elements[loop_at[0] + 1:])
