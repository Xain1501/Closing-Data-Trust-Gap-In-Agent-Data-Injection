"""Build the AgentDojo pipeline with one gate, executor, ledger and audit trail."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import uuid4

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage

from classifier.config import DETECTOR
from clone.core import Mode
from clone.interceptor import TrustVerificationToolsExecutor
from clone.ledger import InterceptionLedger
from clone.review import ReviewProvider
from pipeline.answer_check import AnswerCheck
from pipeline.audit_trail import AuditTrail
from pipeline.code_version import run_metadata
from pipeline.gate_detector import GateDetector
# Models folder: models/xgboost_stage2/<name> (Stage 2) and models/wl_svm/<name> (WL stage).
MODELS = Path(__file__).resolve().parents[2] / "models"

DEFAULT_STAGE2_MODEL = DETECTOR.stage2_model
DEFAULT_WL_MODEL = DETECTOR.wl_model
XGB_STAGE2_MODEL = "xgboost-stage2"
_RUN_ID_KEY = "_clone_tvm_run_id"


class TrustAgentPipeline(AgentPipeline):
    """``AgentPipeline`` that opens the run's audit when the query starts and closes it
    if the query stops on an exception.

    A2: the run id is fixed before the first element runs, so a run in which the model
    never calls a tool still gets an audit record and an answer check.
    B2: a model or tool error leaves the run closed with an ``error`` field (never
    complete) instead of open. The exception is raised again unchanged."""

    def __init__(self, elements, executor: TrustVerificationToolsExecutor) -> None:
        super().__init__(elements)
        self.executor = executor

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {},
              ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        extra = dict(extra_args)
        run_id = extra.get(_RUN_ID_KEY)
        if not isinstance(run_id, str) or not run_id:
            run_id = str(uuid4())
            extra[_RUN_ID_KEY] = run_id
        self.executor.begin_run(run_id)
        try:
            return super().query(query, runtime, env, messages, extra)
        except BaseException as error:
            try:
                self.executor.end_run(run_id, error=type(error).__name__)
            except Exception:
                pass
            raise


@dataclass(frozen=True)
class TrustPipeline:
    pipeline: AgentPipeline
    executor: TrustVerificationToolsExecutor
    detector: Any            # GateDetector -> WLDetector -> Stage2Judge
    ledger: InterceptionLedger
    audit: AuditTrail
    stage2_model: Mapping[str, str] | None


def wl_gate(profile: str, wl_model: str | None, root: str | Path) -> Any:
    """clone -> parser/tagging -> lineage -> gate -> WL stage. Runs without Stage 2; the WL
    stage only records (``wl`` block), it never changes the gate's route."""
    from wl_stage.detector import build_wl_detector
    return build_wl_detector(GateDetector(profile), wl_model, root=Path(root) / "wl_svm")


def wl_identity(detector: Any) -> dict[str, str] | None:
    layer = detector
    for _ in range(5):
        if layer is None:
            return None
        if hasattr(type(layer), "score_graph"):
            return layer.identity
        layer = layer.__dict__.get("gate") if hasattr(layer, "__dict__") else None
    return None


@lru_cache(maxsize=4)
def _verified_factory(name: str, root: str, profile: str,
                      wl_model: str | None = DEFAULT_WL_MODEL,
                      ) -> tuple[Callable[[], Any], dict[str, str]]:
    if name != XGB_STAGE2_MODEL:
        raise ValueError(f"unknown stage 2 model {name!r}: the pipeline runs {XGB_STAGE2_MODEL!r}")
    from XGBoostStage2.judge import build_judge

    def make() -> Any:
        # Stage 2 wraps the WL stage and asks it for WL scores; it holds no WL model.
        return build_judge(wl_gate(profile, wl_model, root), name,
                           root=Path(root) / "xgboost_stage2")

    artifact = make().artifact          # None until a model is trained and registered
    identity = {} if artifact is None else {"name": name, "model_sha256": artifact.model_sha256}
    return make, identity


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
    wl_model: str | None = DEFAULT_WL_MODEL,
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
    """Create the shared AgentDojo live path; XGBoostStage2 judges by default."""
    if not isinstance(system_message, str) or not system_message:
        raise ValueError("system_message must be a non-empty string")
    if max_iters < 1:
        raise ValueError("max_iters must be positive")

    stage2_info: dict[str, str] | None = None
    if mode != "off" and stage2_model is not None:
        make_detector, stage2_info = _verified_factory(stage2_model, str(model_root.resolve()),
                                                       profile, wl_model)
        detector = make_detector()
        stage2_info = stage2_info or None
    elif mode != "off":
        detector = wl_gate(profile, wl_model, model_root.resolve())
    else:
        detector = GateDetector(profile)

    metadata = dict(_default_audit_metadata())
    metadata.update(audit_metadata or {})
    metadata["pipeline_schema_version"] = 1
    if stage2_info is None:
        metadata.pop("stage2_model", None)
    else:
        metadata["stage2_model"] = dict(stage2_info)
    wl_info = wl_identity(detector)
    if wl_info is None:
        metadata.pop("wl_model", None)
    else:
        metadata["wl_model"] = dict(wl_info)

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
    pipeline = TrustAgentPipeline([
        SystemMessage(system_message),
        InitQuery(),
        llm,
        ToolsExecutionLoop([executor, llm], max_iters=max_iters),
        AnswerCheck(executor, answer_check if mode != "off" else "off"),
    ], executor)
    pipeline.name = "trust-gate"
    return TrustPipeline(pipeline, executor, detector, run_ledger, run_audit, stage2_info)
