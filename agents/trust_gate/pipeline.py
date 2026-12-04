"""AgentDojo pipeline that routes tool calls through ADI's shadow-enabled gate."""
from __future__ import annotations

import os
import sys
from pathlib import Path
import time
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
from classifier.config import DETECTOR  # noqa: E402
from clone.review import LoggingReviewer  # noqa: E402
from pipeline.audit_trail import AuditTrail  # noqa: E402
from pipeline.factory import build_trust_pipeline  # noqa: E402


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
    model_name = model if isinstance(model, str) else getattr(model, "name", "custom")
    safe_model = str(model_name).replace("/", "_").replace(":", "_")
    mode = kwargs.get("mode", DETECTOR.mode)
    audit_dir = kwargs.get("audit_dir", DETECTOR.audit_dir)
    audit = None
    if audit_dir is not None and mode != "off":
        stamp = time.strftime("%Y%m%d-%H%M%S")
        audit_root = Path(audit_dir) if Path(audit_dir).is_absolute() else ROOT / audit_dir
        audit = AuditTrail(audit_root / f"trust-gate-{safe_model}-{stamp}-{time.time_ns() % 10**6}.jsonl")
    # C3: benchmark runs have no person to ask. By default a held call is denied with cause
    # "no_reviewer". A harness may pass test_reviewer="deny" / "allow" / "evidence_only"
    # (or set TRUST_GATE_TEST_REVIEWER) for a fixed test answer that is recorded as such.
    review_provider = kwargs.get("review_provider")
    test_reviewer = kwargs.get("test_reviewer", os.environ.get("TRUST_GATE_TEST_REVIEWER"))
    if review_provider is None and test_reviewer:
        review_provider = LoggingReviewer(test_reviewer, f"test-reviewer-{test_reviewer}")
    built = build_trust_pipeline(
        llm,
        audit=audit,
        system_message=system_message,
        stage2_model=kwargs.get("stage2_model", DETECTOR.stage2_model),
        profile=kwargs.get("profile", DETECTOR.profile),
        mode=mode,
        review_provider=review_provider,
        detector_timeout_s=kwargs.get("detector_timeout_s", DETECTOR.detector_timeout_s),
        review_timeout_s=kwargs.get("review_timeout_s", DETECTOR.review_timeout_s),
        max_iters=kwargs.get("max_iters", DETECTOR.max_iters),
        answer_check=kwargs.get("answer_check", DETECTOR.answer_check),
    )
    # ADI files results under the pipeline name: include the model so runs do not collide.
    built.pipeline.name = f"trust-gate-{safe_model}"
    return built.pipeline
