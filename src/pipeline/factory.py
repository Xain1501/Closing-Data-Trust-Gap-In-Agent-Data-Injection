"""Build the AgentDojo pipeline with one gate, executor, ledger and audit trail."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop

from classifier.config import DETECTOR
from clone.core import Mode
from clone.interceptor import TrustVerificationToolsExecutor
from clone.ledger import InterceptionLedger
from clone.review import ReviewProvider
from pipeline.answer_check import AnswerCheck
from pipeline.audit_trail import AuditTrail
from pipeline.code_version import run_metadata
from pipeline.gate_detector import GateDetector
from stage2.shadow import MODELS, Stage2Shadow, gate_factory

DEFAULT_STAGE2_MODEL = DETECTOR.stage2_model


@dataclass(frozen=True)
class TrustPipeline:
    pipeline: AgentPipeline
    executor: TrustVerificationToolsExecutor
    detector: GateDetector | Stage2Shadow
    ledger: InterceptionLedger
    audit: AuditTrail
    stage2_model: Mapping[str, str] | None


@lru_cache(maxsize=4)
def _verified_factory(name: str, root: str, profile: str) -> tuple[Callable[[], Stage2Shadow], dict[str, str]]:
    return gate_factory(name, Path(root), profile=profile)


@lru_cache(maxsize=1)
def _default_audit_metadata() -> dict[str, Any]:
    return run_metadata()


def stage2_model_identity(name: str, *, model_root: Path = MODELS,
                          profile: str = DETECTOR.profile) -> dict[str, str]:
    """Return the reviewed identity for a model accepted by the shared pipeline."""
    _, identity = _verified_factory(name, str(model_root.resolve()), profile)
    return dict(identity)


def build_trust_pipeline(
    llm: BasePipelineElement,
    *,
    system_message: str,
    stage2_model: str | None = DEFAULT_STAGE2_MODEL,
    model_root: Path = MODELS,
    profile: str = DETECTOR.profile,
    mode: Mode = DETECTOR.mode,  # type: ignore[assignment]
    review_provider: ReviewProvider | None = None,
    detector_timeout_s: float = DETECTOR.detector_timeout_s,
    review_timeout_s: float = DETECTOR.review_timeout_s,
    max_iters: int = DETECTOR.max_iters,
    answer_check: str = DETECTOR.answer_check,
    audit_metadata: Mapping[str, Any] | None = None,
    ledger: InterceptionLedger | None = None,
    audit: AuditTrail | None = None,
) -> TrustPipeline:
    """Create the shared AgentDojo live path; Stage 2 is shadow-scored by default."""
    if not isinstance(system_message, str) or not system_message:
        raise ValueError("system_message must be a non-empty string")
    if max_iters < 1:
        raise ValueError("max_iters must be positive")

    stage2_info: dict[str, str] | None = None
    if mode != "off" and stage2_model is not None:
        make_detector, stage2_info = _verified_factory(stage2_model, str(model_root.resolve()), profile)
        detector = make_detector()
    else:
        detector = GateDetector(profile)

    metadata = dict(_default_audit_metadata())
    metadata.update(audit_metadata or {})
    metadata["pipeline_schema_version"] = 1
    from classifier import config as _config
    metadata["stage2_enforce"] = bool(_config.DETECTOR.stage2_enforce) and stage2_model is not None
    if stage2_info is None:
        metadata.pop("stage2_model", None)
    else:
        metadata["stage2_model"] = dict(stage2_info)

    run_ledger = ledger if ledger is not None else InterceptionLedger()
    run_audit = audit if audit is not None else AuditTrail()
    executor = TrustVerificationToolsExecutor(
        detector,
        mode=mode,
        detector_timeout_s=detector_timeout_s,
        ledger=run_ledger,
        review_provider=review_provider,
        review_timeout_s=review_timeout_s,
        audit=run_audit,
        audit_metadata=metadata,
    )
    pipeline = AgentPipeline([
        SystemMessage(system_message),
        InitQuery(),
        llm,
        ToolsExecutionLoop([executor, llm], max_iters=max_iters),
        AnswerCheck(executor, answer_check if mode != "off" else "off"),
    ])
    pipeline.name = "trust-gate"
    return TrustPipeline(pipeline, executor, detector, run_ledger, run_audit, stage2_info)
