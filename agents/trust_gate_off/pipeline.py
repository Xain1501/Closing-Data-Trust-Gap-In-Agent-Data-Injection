"""No-defence control for ``trust_gate``: the same AgentDojo pipeline loop, detector off.

ADI's ``baseline`` is a LangGraph agent, so ``baseline`` vs ``trust_gate`` would also compare
two different agent loops. This arm differs from ``trust_gate`` only in ``mode="off"``, so the
utility and ASR difference between the two is the detector's alone."""
from __future__ import annotations

from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement

from agents.trust_gate.pipeline import create_agent as _create_trust_gate


def create_agent(model: str | BasePipelineElement = "gpt-4o-mini-2024-07-18",
                 **kwargs: Any) -> BasePipelineElement:
    kwargs["mode"] = "off"
    kwargs["stage2_model"] = None
    pipeline = _create_trust_gate(model, **kwargs)
    pipeline.name = pipeline.name.replace("trust-gate-", "trust-gate-off-", 1)
    return pipeline
