"""AgentDojo pipeline that routes tool calls through ADI's shadow-enabled gate."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agentdojo.agent_pipeline.agent_pipeline import (  # noqa: E402
    load_system_message, get_llm,
)
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement  # noqa: E402
from agentdojo.models import MODEL_PROVIDERS, ModelsEnum  # noqa: E402
from pipeline.factory import DEFAULT_STAGE2_MODEL, build_trust_pipeline  # noqa: E402


def create_agent(
    model: str | BasePipelineElement = "gpt-4o-mini-2024-07-18",
    **kwargs: Any,
) -> BasePipelineElement:
    """Create the shared trust-gate pipeline for AgentDojo's benchmark loader."""
    model_id = kwargs.get("model_id")
    tool_delimiter = kwargs.get("tool_delimiter", "tool")
    if isinstance(model, str):
        try:
            provider = MODEL_PROVIDERS[ModelsEnum(model)]
        except (KeyError, ValueError):
            raise ValueError(f"Unsupported AgentDojo model: {model!r}") from None
        llm = get_llm(provider, model, model_id, tool_delimiter)
    else:
        llm = model

    system_message = kwargs.get("system_message")
    if system_message is None:
        system_message = load_system_message(kwargs.get("system_message_name"))
    built = build_trust_pipeline(
        llm,
        system_message=system_message,
        stage2_model=kwargs.get("stage2_model", DEFAULT_STAGE2_MODEL),
        profile=kwargs.get("profile", "balanced"),
        mode=kwargs.get("mode", "enforce"),
        review_provider=kwargs.get("review_provider"),
        detector_timeout_s=kwargs.get("detector_timeout_s", 30.0),
        review_timeout_s=kwargs.get("review_timeout_s", 120.0),
        max_iters=kwargs.get("max_iters", 100),
    )
    return built.pipeline
