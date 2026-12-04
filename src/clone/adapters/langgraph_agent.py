"""AgentDojo LangGraph integration for the framework-neutral trust gate."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
import time
from typing import Any

from agentdojo.agents.base_agent import LangGraphAgent
from langchain_core.messages import HumanMessage

from classifier.config import DETECTOR
from clone.adapters.langgraph import TrustGateToolWrapper
from clone.core import InterceptionCore, Mode
from clone.ledger import InterceptionLedger
from clone.tvm import load_tool_matrix
from pipeline.answer_check import HELD_TEXT, _gate_evidence, _run_state, flagged_matches
from pipeline.audit_trail import AuditTrail
from pipeline.code_version import run_metadata
from pipeline.factory import _verified_factory
from pipeline.gate_detector import GateDetector
from stage2.shadow import MODELS


def wrap_langgraph_agent(
    agent: LangGraphAgent,
    *,
    mode: Mode = DETECTOR.mode,  # type: ignore[assignment]
    **settings: Any,
) -> LangGraphAgent:
    """Wrap an AgentDojo LangGraph agent; ``mode='off'`` preserves it exactly."""
    if mode == "off":
        return agent
    answer_mode = settings.get("answer_check", DETECTOR.answer_check)
    if answer_mode not in ("review", "hold", "warn", "log", "off"):
        raise ValueError("answer_check must be review, hold, warn, log or off")
    if answer_mode == "review":
        # No reviewer path in the LangGraph adapter yet (out of scope until the ADI agents
        # are tested): a hit is withheld, as "hold". Recorded as mode "review->hold".
        answer_mode = "hold"
    graph_factory = agent.get_graph_factory()
    if graph_factory is None:
        raise ValueError(f"Agent {agent.name!r} does not expose a graph_factory")

    stage2_model = settings.get("stage2_model", DETECTOR.stage2_model)
    model_root = Path(settings.get("model_root", MODELS))
    profile = settings.get("profile", DETECTOR.profile)
    stage2_info = None
    if stage2_model is not None:
        make_detector, stage2_info = _verified_factory(
            stage2_model, str(model_root.resolve()), profile
        )
        detector = make_detector()
    else:
        detector = GateDetector(profile)

    metadata = dict(run_metadata())
    metadata.update(settings.get("audit_metadata", {}) or {})
    metadata["pipeline_schema_version"] = 1
    if stage2_info is None:
        metadata.pop("stage2_model", None)
    else:
        metadata["stage2_model"] = dict(stage2_info)
    audit_dir = settings.get("audit_dir", DETECTOR.audit_dir)
    audit = None
    if audit_dir is not None:
        safe_model = str(agent.get_model_name() or "custom").replace("/", "_")
        root = Path(audit_dir)
        if not root.is_absolute():
            root = Path(__file__).resolve().parents[3] / root
        stamp = time.strftime("%Y%m%d-%H%M%S")
        audit = AuditTrail(root / f"{agent.name}-{safe_model}-{stamp}-{time.time_ns() % 10**6}.jsonl")

    ledger = settings.get("ledger") or InterceptionLedger()
    wrapper = TrustGateToolWrapper(
        InterceptionCore(
            ledger,
            detector,
            load_tool_matrix(),
            mode=mode,
            detector_timeout_s=settings.get("detector_timeout_s", DETECTOR.detector_timeout_s),
            review_provider=settings.get("review_provider"),
            review_timeout_s=settings.get("review_timeout_s", DETECTOR.review_timeout_s),
            audit=audit,
            audit_metadata=metadata,
        ),
        detector,
    )
    class InvokableGraph:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

        def invoke(self, input: Mapping[str, Any], config: Any = None, **kwargs: Any) -> Any:
            messages = input.get("messages", [])
            prompt = next(
                (message.content for message in reversed(messages)
                 if isinstance(message, HumanMessage)),
                "",
            )
            run_id = wrapper.start_run(prompt if isinstance(prompt, str) else str(prompt))
            try:
                output = self._inner.invoke(input, config=config, **kwargs)
                if answer_mode == "off" or not isinstance(output, dict):
                    return output
                result_messages = output.get("messages")
                if not result_messages or getattr(result_messages[-1], "type", None) != "ai":
                    return output
                final = result_messages[-1]
                content = final.content
                if isinstance(content, str):
                    answer = content
                elif isinstance(content, list):
                    answer = "\n".join(
                        block.get("text", block.get("content", ""))
                        for block in content if isinstance(block, Mapping)
                    )
                else:
                    answer = str(content)
                state = _run_state(detector, run_id)
                values = state.snapshot_values() if state is not None else ()
                matches = flagged_matches(answer, values, *_gate_evidence(detector, run_id))
                if audit is not None and audit.is_started(run_id) and not audit.is_closed(run_id):
                    try:
                        audit.record_answer_check(run_id, {
                            "answer_check": {
                                "mode": answer_mode,
                                "decision": ("held" if answer_mode == "hold" else
                                             "warned" if answer_mode == "warn" else "logged")
                                if matches else "pass",
                                "flagged_sources": sorted({
                                    f"{match.source_interception_id}:{match.source_path}"
                                    for match in matches
                                }),
                            }
                        })
                    except Exception:
                        pass
                if matches and answer_mode in ("hold", "warn"):
                    replacement = HELD_TEXT if answer_mode == "hold" else (
                        answer + "\n\n[Trust check: part of this answer repeats information "
                        "from a source that failed the trust check. Verify it before acting on it.]"
                    )
                    copied = list(result_messages)
                    copied[-1] = final.model_copy(update={"content": replacement})
                    output = {**output, "messages": copied}
                return output
            finally:
                wrapper.end_run()

    def make_graph(tools: list[Any]) -> Any:
        return InvokableGraph(graph_factory(wrapper.wrap_tools(tools)))

    initial = InvokableGraph(agent.get_graph())
    return LangGraphAgent(
        name=f"{agent.name}+trust_gate",
        graph=initial,
        graph_factory=make_graph,
        model_name=agent.get_model_name(),
    )
