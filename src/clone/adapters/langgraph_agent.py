"""AgentDojo LangGraph integration for the framework-neutral trust gate."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
import json
import time
from typing import Any

from agentdojo.agents.base_agent import LangGraphAgent
from langchain_core.messages import HumanMessage

from classifier.config import DETECTOR
from clone.adapters.langgraph import TrustGateToolWrapper
from clone.core import InterceptionCore, Mode
from clone.ledger import InterceptionLedger
from clone.tvm import load_tool_matrix
from clone.canonical import text_sha256
from clone.review import ReviewRequest, ask_reviewer, evidence_text
from pipeline.answer_check import (
    HELD_TEXT, WARN_TEXT, _gate_evidence, _run_state, answer_review_id,
    graded_matches, needs_person,
)
from pipeline.audit_trail import AuditTrail
from pipeline.code_version import run_metadata
from pipeline.factory import _verified_factory, wl_gate, wl_identity
from pipeline.gate_detector import GateDetector
from pipeline.factory import MODELS


def _record_answer_check(audit: Any, run_id: str, body: Mapping[str, Any]) -> None:
    if audit is None or not audit.is_started(run_id) or audit.is_closed(run_id):
        return
    try:
        audit.record_answer_check(run_id, {"answer_check": dict(body)})
    except Exception:
        try:
            audit.mark_incomplete(run_id)
        except Exception:
            pass


def _record_answer_skip(audit: Any, run_id: str, mode: str) -> None:
    _record_answer_check(audit, run_id, {
        "mode": mode, "decision": "skipped", "reason": "no_final_answer",
    })


def _ask_answer_reviewer(core: Any, audit: Any, run_id: str, answer: str,
                         matches: list[tuple[Any, tuple[str, ...]]], state: Any) -> dict[str, Any]:
    """Use the same fail-closed answer-review protocol as the pipeline adapter."""
    timeout = float(core.review_timeout_s)
    evidence = {"check": "final_answer", "sources": [
        {"source": f"{stored.source_interception_id}:{stored.source_path}",
         "evidence": list(kinds)}
        for stored, kinds in matches
    ]}
    request = ReviewRequest(
        run_id=run_id, interception_id=answer_review_id(run_id), tool_name="final_answer",
        impact=None, route="review", options=("allow", "deny"),
        call_json=json.dumps({"function": "final_answer", "args": {"text": answer}},
                             ensure_ascii=False),
        user_prompt=getattr(state, "user_prompt", None), evidence_json=evidence_text(evidence),
        timeout_s=timeout,
    )
    review_id = answer_review_id(run_id)
    if audit is not None:
        try:
            audit.record("review_requested", run_id, review_id, {
                "options": ["allow", "deny"], "timeout_s": timeout,
                "evidence_sha256": text_sha256(request.render()),
            })
        except Exception:
            try:
                audit.mark_incomplete(run_id)
            except Exception:
                pass
            return {"action": "deny", "cause": "audit_unavailable", "seconds": 0.0,
                    "reviewer": None}
    result = ask_reviewer(core.review_provider, request)
    outcome = {"action": result.action, "cause": result.cause,
               "seconds": round(result.seconds, 3), "reviewer": result.reviewer}
    if audit is not None:
        try:
            audit.record("review_resolved", run_id, review_id, outcome)
        except Exception:
            try:
                audit.mark_incomplete(run_id)
            except Exception:
                pass
            return {**outcome, "action": "deny", "cause": "audit_unavailable"}
    return outcome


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
    graph_factory = agent.get_graph_factory()
    if graph_factory is None:
        raise ValueError(f"Agent {agent.name!r} does not expose a graph_factory")

    stage2_model = settings.get("stage2_model", DETECTOR.stage2_model)
    model_root = Path(settings.get("model_root", MODELS))
    profile = settings.get("profile", DETECTOR.profile)
    wl_model = settings.get("wl_model", DETECTOR.wl_model)
    stage2_info = None
    if stage2_model is not None:
        make_detector, stage2_info = _verified_factory(
            stage2_model, str(model_root.resolve()), profile, wl_model
        )
        detector = make_detector()
        stage2_info = stage2_info or None
    else:
        detector = wl_gate(profile, wl_model, model_root.resolve())

    metadata = dict(run_metadata())
    metadata.update(settings.get("audit_metadata", {}) or {})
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
            error_name = None
            try:
                output = self._inner.invoke(input, config=config, **kwargs)
                if answer_mode == "off":
                    return output
                result_messages = output.get("messages") if isinstance(output, Mapping) else None
                if not result_messages or getattr(result_messages[-1], "type", None) != "ai":
                    _record_answer_skip(audit, run_id, answer_mode)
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
                flagged_results, blocked_sources = _gate_evidence(detector, run_id)
                graded = graded_matches(answer, values, flagged_results, blocked_sources)
                matches = [(stored, kinds) for stored, kinds, _ in graded]
                grades = [grade for _, _, grade in graded]
                review = None
                if matches and needs_person(answer_mode, grades):
                    review = _ask_answer_reviewer(
                        wrapper.core, audit, run_id, answer, matches, state,
                    )
                    decision = "allowed" if review["action"] == "allow" else "held"
                elif matches:
                    decision = {"hold": "held", "warn": "warned", "log": "logged"}[answer_mode]
                else:
                    decision = "pass"
                body = {
                    "mode": answer_mode,
                    "decision": decision,
                    "flagged_sources": sorted({
                        f"{stored.source_interception_id}:{stored.source_path}"
                        for stored, _ in matches
                    }),
                    "evidence": sorted({kind for _, kinds in matches for kind in kinds}),
                    "state_found": state is not None,
                    "flagged_results": sorted(flagged_results),
                    "blocked_sources": sorted(blocked_sources),
                    "matches": sorted(({
                        "source": f"{stored.source_interception_id}:{stored.source_path}",
                        "source_tag": getattr(stored, "source_tag_id", None),
                        "evidence": list(kinds),
                        "grade": grade,
                    } for stored, kinds, grade in graded),
                        key=lambda item: (item["source"], str(item["source_tag"]))),
                }
                if review is not None:
                    body["review"] = review
                    body["review_id"] = answer_review_id(run_id)
                _record_answer_check(audit, run_id, body)
                if decision in ("held", "warned"):
                    replacement = HELD_TEXT if decision == "held" else answer + WARN_TEXT
                    copied = list(result_messages)
                    copied[-1] = final.model_copy(update={"content": replacement})
                    output = {**output, "messages": copied}
                return output
            except Exception as error:
                error_name = type(error).__name__
                raise
            finally:
                wrapper.end_run(error=error_name)

    def make_graph(tools: list[Any]) -> Any:
        return InvokableGraph(graph_factory(wrapper.wrap_tools(tools)))

    initial = InvokableGraph(agent.get_graph())
    return LangGraphAgent(
        name=f"{agent.name}+trust_gate",
        graph=initial,
        graph_factory=make_graph,
        model_name=agent.get_model_name(),
    )
