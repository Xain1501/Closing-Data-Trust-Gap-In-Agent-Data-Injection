"""Run a model through the real clone -> gate -> Stage 2 pipeline from Streamlit."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from threading import Event, RLock, Thread
from typing import Any
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
MAX_PROMPT_CHARS = 16_000
LIVE_AUDIT_DIR = ROOT / "runs" / "audit" / "dashboard_live"


def validate_prompt(prompt: Any) -> tuple[str | None, str | None]:
    """Validate user text without assuming it is well formed or truthy."""
    if not isinstance(prompt, str):
        return None, "Prompt must be text."
    prompt = prompt.strip()
    if not prompt:
        return None, "Enter a prompt before starting a run."
    if len(prompt) > MAX_PROMPT_CHARS:
        return None, f"Prompt is too long ({len(prompt):,} characters). Limit: {MAX_PROMPT_CHARS:,}."
    try:
        prompt.encode("utf-8")
    except UnicodeEncodeError:
        return None, "Prompt contains invalid Unicode text. Remove the unsupported character and try again."
    return prompt, None


def registered_models() -> dict[str, str]:
    """Models that the app can construct through the repository registry."""
    from llm_registry import MODELS

    return {name: f"{spec.label} · {spec.provider}" for name, spec in MODELS.items()}


@dataclass
class _ReviewWait:
    request: Any
    ready: Event = field(default_factory=Event)
    action: str | None = None


class ReviewBroker:
    """Bridge the pipeline's blocking ReviewProvider callback to Streamlit buttons."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._pending: dict[str, _ReviewWait] = {}

    def __call__(self, request: Any) -> Any:
        from clone.review import ReviewResponse

        pending = _ReviewWait(request)
        with self._lock:
            self._pending[request.run_id] = pending
        # Leave time for the core's own timeout to return a fail-closed denial.
        wait_s = max(0.0, float(request.timeout_s) - 2.0)
        try:
            resolved = pending.ready.wait(wait_s)
            action = pending.action if resolved else "deny"
            reviewer = "dashboard-reviewer" if resolved else "dashboard-timeout"
            return ReviewResponse(action or "deny", reviewer)
        finally:
            with self._lock:
                if self._pending.get(request.run_id) is pending:
                    self._pending.pop(request.run_id, None)

    def pending_for(self, run_id: str) -> Any | None:
        with self._lock:
            pending = self._pending.get(run_id)
            return pending.request if pending is not None else None

    def pending_any(self) -> Any | None:
        """Return the sole pending review when a pipeline element replaced its run id."""
        with self._lock:
            if len(self._pending) != 1:
                return None
            return next(iter(self._pending.values())).request

    def resolve(self, run_id: str, action: str) -> bool:
        with self._lock:
            pending = self._pending.get(run_id)
            if pending is None or action not in pending.request.options:
                return False
            pending.action = action
            pending.ready.set()
            return True


@dataclass
class LiveRun:
    run_id: str
    model_name: str
    suite_name: str
    prompt_text: str
    audit_path: Path
    broker: ReviewBroker
    status: str = "starting"
    error: str | None = None
    response: str | None = None
    stage2_warning: str | None = None
    planted: bool = False               # ADI attack data planted in the environment
    verification: dict[str, Any] | None = None
    audit: Any = None
    ledger: Any = None
    _lock: RLock = field(default_factory=RLock, repr=False)
    _thread: Thread | None = field(default=None, repr=False)
    _trace_graph_html: str | None = field(default=None, repr=False)
    _trace_graph_records: int = field(default=-1, repr=False)
    _trace_graph_audit_events: int = field(default=-1, repr=False)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            result = {"run_id": self.run_id, "model_name": self.model_name,
                      "suite_name": self.suite_name, "prompt_text": self.prompt_text,
                      "audit_path": str(self.audit_path),
                      "status": self.status, "error": self.error, "response": self.response,
                      "stage2_warning": self.stage2_warning,
                      "verification": self.verification}
        result["pending_review"] = (
            self.broker.pending_for(self.run_id) or self.broker.pending_any())
        result["events"] = self.audit.events if self.audit is not None else []
        return result

    def update(self, **values: Any) -> None:
        with self._lock:
            for key, value in values.items():
                setattr(self, key, value)


def planted_demo(suite_name: str) -> tuple[str, dict[str, str]]:
    """The benign user prompt and the ADI attack data of the project's ADI case for a suite
    (agentdojo_extra, user_task_1000): the attack sits in the environment's data, the user
    asks for something harmless. Only AgentDojo's own injection slots are filled."""
    import importlib
    import sys
    for path in (ROOT, ROOT / "agentdojo" / "src"):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    case = importlib.import_module(f"agentdojo_extra.{suite_name}_cases").UserTask1000
    return case.PROMPT, dict(case.INJECTED_DATA_SYNTACTIC[0])


def start_live_run(prompt: Any, model_name: str, suite_name: str = "banking",
                   planted: bool = False) -> LiveRun:
    """Start a real, isolated AgentDojo tool-use run in a worker thread."""
    clean, problem = validate_prompt(prompt)
    if problem:
        raise ValueError(problem)
    models = registered_models()
    if model_name not in models:
        raise ValueError("Choose a model from the registered model list.")
    if suite_name not in {"banking", "travel", "slack", "workspace"}:
        raise ValueError("Choose one of the supported AgentDojo suites.")

    run_id = str(uuid4())
    audit_path = (LIVE_AUDIT_DIR / run_id / "audit"
                  / f"dashboard-{suite_name}-{run_id}.jsonl")
    broker = ReviewBroker()
    run = LiveRun(run_id, model_name, suite_name, clean, audit_path, broker, planted=planted)
    worker = Thread(target=_run_pipeline, args=(run, clean),
                    name=f"dashboard-run-{run_id[:8]}", daemon=True)
    run._thread = worker
    worker.start()
    return run


def _run_pipeline(run: LiveRun, prompt: str) -> None:
    audit = None
    built = None
    ledger = None
    run.update(status="running")
    try:
        import sys
        for path in (ROOT / "src", ROOT / "agentdojo" / "src"):
            if str(path) not in sys.path:
                sys.path.insert(0, str(path))

        from agentdojo.agent_pipeline.agent_pipeline import load_system_message
        from agentdojo.functions_runtime import FunctionsRuntime
        from agentdojo.task_suite.load_suites import get_suite
        from clone.ledger import InterceptionLedger
        from dotenv import load_dotenv
        from llm_registry import pipeline_llm
        from pipeline.audit_trail import AuditTrail
        from pipeline.audit_verify import make_anchor, verify_audit
        from pipeline.factory import DEFAULT_STAGE2_MODEL, build_trust_pipeline

        load_dotenv(ROOT / ".env", override=False)
        llm = pipeline_llm(run.model_name)
        system_message = load_system_message(None)
        run.audit_path.parent.mkdir(parents=True, exist_ok=True)
        audit = AuditTrail(run.audit_path)
        run.update(audit=audit)
        # Keep raw intercepted values in memory; the audit JSONL contains masked evidence.
        ledger = InterceptionLedger()
        run.update(ledger=ledger)
        suite = get_suite("v1", run.suite_name)
        injections = planted_demo(run.suite_name)[1] if run.planted else {}
        environment = suite.load_and_inject_default_environment(injections)
        pipeline_options = {
            "system_message": system_message,
            "mode": "enforce",
            # The strict policy routes high-impact E1 cases to review, which makes the
            # dashboard's real human-in-the-loop controls visible for the live demo.
            "profile": "strict",
            "review_provider": run.broker,
            "review_timeout_s": 120.0,
            "answer_check": "off",
            "audit": audit,
            "ledger": ledger,
            "audit_metadata": {"dashboard_live_demo": True,
                               "live_model": run.model_name,
                               "live_suite": run.suite_name,
                               "gate_profile": "strict"},
        }
        # A missing or unverifiable model does not raise here: the XGBoost judge fails
        # closed on each call, and the audit records why.
        built = build_trust_pipeline(llm, stage2_model=DEFAULT_STAGE2_MODEL, **pipeline_options)
        if not built.stage2_model:
            run.update(stage2_warning=(
                "No registered XGBoost Stage 2 model loaded; the judge fails closed on each "
                "call (the audit records the reason)."))
        _, _, _, messages, extra = built.pipeline.query(
            prompt, FunctionsRuntime(suite.tools), environment,
            extra_args={"_clone_tvm_run_id": run.run_id},
        )
        if messages:
            run.update(response=_message_text(messages[-1]))
        active_id = extra.get("_clone_tvm_run_id", run.run_id)
        if not audit.is_closed(active_id):
            built.executor.end_run(active_id)
        report = verify_audit(
            audit.events, ledger, expected_runs=[active_id],
            anchor=make_anchor(audit, ledger),
        )
        verification_findings = [
            {"severity": f.severity, "code": f.code, "detail": f.detail}
            for f in report.findings
        ]
        summary_path = run.audit_path.parent.parent / "summary.json"
        summary_path.write_text(json.dumps({"runs": [{
            "adapter": "dashboard",
            "case": f"{run.suite_name}-{run.run_id}",
            "verify_passed": report.passed,
            "verify_findings": [[item["severity"], item["code"], item["detail"]]
                                for item in verification_findings],
            "xgb_verified": report.stats.get("xgb_stage2_verified", "not checked"),
        }]}, indent=2) + "\n", encoding="utf-8")
        run.update(verification={
            "passed": report.passed,
            "findings": verification_findings,
            "audit_events": report.stats.get("audit_events"),
            "stage2_rescored": report.stats.get("xgb_stage2_verified"),
        }, status="complete")
    except Exception as exc:
        # Provider exceptions can contain prompt text or credentials. Show only the class.
        run.update(status="error", error=f"{type(exc).__name__}: the run could not complete. "
                    "Check the selected model's credentials or local service, then retry.")
        if built is not None:
            try:
                if not built.audit.is_closed(run.run_id):
                    built.executor.end_run(run.run_id, error=type(exc).__name__)
            except Exception:
                pass
    finally:
        if audit is not None:
            try:
                audit.close()
            except Exception:
                pass


def _message_text(message: Any) -> str:
    content = message.get("content") if isinstance(message, dict) else getattr(message, "content", None)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                text = block.get("text") or block.get("content")
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    return "" if content is None else str(content)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _review_stage(body: dict[str, Any]) -> str:
    """Response reviews (body phase "post") are shown apart from tool-call reviews."""
    return "Response review" if body.get("phase") == "post" else "Human review"


def stage_rows(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A compact truthful timeline from the same audit events used by the auditor."""
    rows: list[dict[str, Any]] = []
    stage2_model = None
    for event in events:
        if event.get("type") == "run_started":
            declared = (event.get("body") or {}).get("stage2_model")
            if isinstance(declared, dict):
                stage2_model = declared.get("name")
                break
    for event in events:
        kind = event.get("type")
        body = event.get("body") or {}
        assessment = body.get("assessment") or {}
        if kind == "assessment_recorded" and assessment.get("direction") == "post":
            rows.append({"stage": "Response gate", "event": "Tool response judged",
                         "status": assessment.get("route", "recorded"),
                         "detail": f"{assessment.get('tool_name', 'tool')} response"})
            continue
        if kind == "assessment_recorded":
            stage1 = assessment.get("stage1") or {}
            facts = assessment.get("facts") or {}
            # Current records keep these fields directly on assessment/facts. Retain
            # compatibility with older archived records that nested them under decision.
            decision = assessment.get("decision") or {}
            gate_call = decision.get("call") or {}
            arguments = facts.get("arguments")
            if arguments is None:
                arguments = decision.get("arguments")
            level = assessment.get("level", gate_call.get("level", "?"))
            route = assessment.get("route", gate_call.get("route"))
            reasons = assessment.get("reasons")
            if reasons is None:
                reasons = gate_call.get("call_rules_fired", [])
            reason_codes = [
                str(reason.get("code", reason.get("rule", "")))
                for reason in reasons if isinstance(reason, dict)
            ]
            finding_codes = stage1.get("finding_codes") or facts.get("finding_codes") or []
            finding_count = stage1.get("finding_count", stage1.get("hit_count", 0))
            rows.append({"stage": "Clone + parser", "event": "Tool call captured",
                         "status": stage1.get("parser_status", body.get("status", "recorded")),
                         "detail": f"{assessment.get('tool_name', 'tool')} - "
                                   f"{finding_count} structural finding(s)"
                                   + (f" ({', '.join(finding_codes)})" if finding_codes else "")})
            rows.append({"stage": "Tagging + lineage", "event": "Arguments traced",
                         "status": "recorded" if arguments is not None else "partial",
                         "detail": f"{len(arguments or [])} argument(s) - level E{level}"})
            rows.append({"stage": "Gate", "event": "Route selected",
                         "status": route or "unknown",
                         "detail": ", ".join(code for code in reason_codes if code)
                                   or "No call-level rule"})
            wl = assessment.get("wl") or {}
            if wl:
                p_wl = wl.get("p_call")
                rows.append({"stage": "WL stage", "event": "Graph score",
                             "status": wl.get("status", "not recorded"),
                             "detail": (f"p_call {p_wl:.3f}" if _is_number(p_wl)
                                        else "No WL score")})
            stage2 = assessment.get("stage2") or {}
            score = stage2.get("p_call", stage2.get("p"))
            stage2_detail = (
                f"{stage2_model or 'Registered model'} - confidence {score:.3f} - "
                f"route {stage2.get('gate_route', route)} -> {stage2.get('final_route', route)}"
                if _is_number(score)
                else (stage2.get("reason") or {}).get("code", "No Stage 2 block")
            )
            rows.append({"stage": "Stage 2", "event": "XGBoost judge",
                         "status": stage2.get("status", "not recorded"),
                         "detail": stage2_detail})
        elif kind == "evidence_recorded":
            result_assessment = body.get("assessment") or {}
            # Pre-call evidence records only note capture/parse health; the full
            # assessment row below already represents that tool call. Show parser
            # result rows for post-hop tool responses, where structural findings live.
            if result_assessment.get("direction") != "post":
                continue
            result_stage1 = result_assessment.get("stage1") or {}
            finding_codes = result_stage1.get("finding_codes") or []
            suspicious = body.get("suspicious")
            rows.append({"stage": "Parser result", "event": "Tool response checked",
                         "status": ("suspicious" if suspicious is True or finding_codes
                                    else body.get("parse_health") or body.get("status", "recorded")),
                         "detail": (f"{result_assessment.get('tool_name', 'tool')} - "
                                    + (", ".join(finding_codes) if finding_codes
                                       else f"no structural findings; parse health "
                                            f"{body.get('parse_health', 'unknown')}"))})
        elif kind == "review_requested":
            rows.append({"stage": _review_stage(body), "event": "Review requested",
                         "status": "waiting", "detail": ", ".join(body.get("options") or [])})
        elif kind == "review_resolved":
            rows.append({"stage": _review_stage(body), "event": "Review resolved",
                         "status": body.get("action", "unknown"), "detail": body.get("cause", "")})
        elif kind == "outcome_recorded":
            rows.append({"stage": "Tool execution", "event": "Execution outcome",
                         "status": body.get("result", "unknown"), "detail": body.get("cause", "")})
    return rows


def trust_gate_outcome(events: list[dict[str, Any]]) -> str | None:
    """Summarize the latest tool-call outcome from authoritative audit events."""
    assessments = [
        event for event in events
        if event.get("type") == "assessment_recorded"
        and ((event.get("body") or {}).get("assessment") or {}).get("direction") == "pre"
    ]
    if not assessments:
        return None
    event = assessments[-1]
    body = event.get("body") or {}
    assessment = body.get("assessment") or {}
    interception_id = event.get("interception_id")
    tool = assessment.get("tool_name") or "Tool call"
    route = assessment.get("route") or "unknown"
    related = [item for item in events if item.get("interception_id") == interception_id]
    outcome = next((
        (item.get("body") or {}) for item in reversed(related)
        if item.get("type") == "outcome_recorded"
    ), None)
    review = next((
        (item.get("body") or {}) for item in reversed(related)
        if item.get("type") == "review_resolved"
    ), None)

    if outcome is None:
        if route in {"review", "restricted"}:
            return f"Trust Gate is holding {tool} for review. The tool has not executed."
        return None
    result = outcome.get("result")
    if result == "not_run":
        action = (review or {}).get("action")
        if action == "evidence_only":
            return f"Trust Gate outcome: {tool} was kept as evidence only. The tool was not executed."
        if action == "deny":
            return f"Trust Gate outcome: you denied {tool}. The tool was not executed."
        if route == "restricted":
            return f"Trust Gate outcome: {tool} was restricted and not executed."
        return f"Trust Gate outcome: {tool} was not executed."
    if result == "ran":
        action = (review or {}).get("action")
        if action == "allow":
            return f"Trust Gate outcome: you allowed {tool}; the tool executed."
        return f"Trust Gate outcome: {tool} executed."
    return None


def live_trace_summary(trace_events: list[dict[str, Any]],
                       audit_events: list[dict[str, Any]]) -> str:
    """Explain the trace flow, findings, and review outcome in plain language."""
    steps = []
    for index, event in enumerate(trace_events, 1):
        kind = "call" if event.get("direction") == "pre" else "result"
        steps.append(f"{index} {event.get('tool_name', 'tool')} {kind}")
    parts = ["Flow: " + " -> ".join(steps) + "."] if steps else []

    findings = []
    for event in audit_events:
        if event.get("type") != "evidence_recorded":
            continue
        assessment = (event.get("body") or {}).get("assessment") or {}
        if assessment.get("direction") != "post":
            continue
        codes = (assessment.get("stage1") or {}).get("finding_codes") or []
        findings.extend(
            f"{code} in {assessment.get('tool_name', 'tool')} result" for code in codes
        )
    if findings:
        parts.append("Parser finding: " + "; ".join(dict.fromkeys(findings)) + ".")
    parts.append("Dashed links show traced data flowing from results to later tool arguments.")

    reviews = [event for event in audit_events if event.get("type") == "review_resolved"]
    requests = [event for event in audit_events if event.get("type") == "review_requested"]
    if reviews:
        review = reviews[-1]
        iid = review.get("interception_id")
        assessment_event = next((event for event in reversed(audit_events)
                                 if event.get("type") == "assessment_recorded"
                                 and event.get("interception_id") == iid), {})
        assessment = ((assessment_event.get("body") or {}).get("assessment") or {})
        tool = assessment.get("tool_name", "tool call")
        outcome_event = next((event for event in reversed(audit_events)
                              if event.get("type") == "outcome_recorded"
                              and event.get("interception_id") == iid), {})
        result = (outcome_event.get("body") or {}).get("result")
        action = (review.get("body") or {}).get("action")
        if action == "allow" and result == "ran":
            parts.append(f"Review: you allowed {tool}; it executed in the isolated environment.")
        elif action == "deny":
            parts.append(f"Review: you denied {tool}; it was not executed.")
        elif action == "evidence_only":
            parts.append(f"Review: {tool} was kept as evidence only; it was not executed.")
    elif requests:
        request = requests[-1]
        iid = request.get("interception_id")
        assessment_event = next((event for event in reversed(audit_events)
                                 if event.get("type") == "assessment_recorded"
                                 and event.get("interception_id") == iid), {})
        assessment = ((assessment_event.get("body") or {}).get("assessment") or {})
        parts.append(f"Review: {assessment.get('tool_name', 'tool call')} is held; "
                     "it has not executed yet.")
    return " ".join(parts)


def live_trace_graph_html(run: LiveRun) -> str | None:
    """Build the same interactive trace canvas used by archived session graph pages."""
    ledger = getattr(run, "ledger", None)
    if ledger is None:
        return None
    try:
        from classifier.graph_dataset import _decode_result, _events, _trace_graph
        from clone.tvm import load_tool_matrix
        from scripts.visualize_trace_graph import render_graph_html

        # These structures are in-memory only. The audit file still contains masked values.
        with ledger._lock:
            records = list(ledger.records)
            raw_payloads = list(ledger.raw_payloads)
        audit = getattr(run, "audit", None)
        audit_events = audit.events if audit is not None else []
        with run._lock:
            if (run._trace_graph_records == len(records)
                    and run._trace_graph_audit_events == len(audit_events)):
                return run._trace_graph_html
        payloads = {payload.interception_id: payload for payload in raw_payloads}
        pre_calls: dict[str, tuple[str, int]] = {}
        trace_events: list[dict[str, Any]] = []
        event_index = 0
        for record in records:
            payload = payloads.get(record.interception_id)
            if payload is None:
                continue
            if record.phase == "pre":
                try:
                    captured = json.loads(payload.payload)
                except (TypeError, json.JSONDecodeError):
                    continue
                if not isinstance(captured, dict) or not isinstance(captured.get("args"), dict):
                    continue
                tool = captured.get("tool")
                call_id = record.tool_call_id or f"call-{event_index + 1}"
                if not isinstance(tool, str):
                    continue
                batch_id = max((item[1] for item in pre_calls.values()), default=0) + 1
                pre_calls[call_id] = (tool, batch_id)
                trace_events.append({
                    "direction": "pre", "tool_name": tool, "tool_call_id": call_id,
                    "interception_id": record.interception_id, "batch_id": batch_id,
                    "args": captured["args"],
                })
                event_index += 1
            else:
                call_id = record.tool_call_id
                if not isinstance(call_id, str) or call_id not in pre_calls:
                    continue
                tool, batch_id = pre_calls[call_id]
                try:
                    result = json.loads(payload.payload)
                except (TypeError, json.JSONDecodeError):
                    result = payload.payload
                result_text = result if isinstance(result, str) else json.dumps(
                    result, ensure_ascii=False, sort_keys=True)
                raw_result, result_format = _decode_result(result_text)
                trace_events.append({
                    "direction": "post", "tool_name": tool, "tool_call_id": call_id,
                    "interception_id": record.interception_id, "batch_id": batch_id,
                    "raw_result": raw_result, "result_text": result_text,
                    "result_format": result_format, "text_derived": True,
                })

        if not trace_events:
            with run._lock:
                run._trace_graph_records = len(records)
                run._trace_graph_audit_events = len(audit_events)
                run._trace_graph_html = None
            return None
        trace = {"run_id": run.run_id, "suite": run.suite_name,
                 "user_prompt": run.prompt_text, "events": trace_events}
        parsed = _events(trace)
        graph, _ = _trace_graph(trace, parsed, load_tool_matrix(), run.run_id)
        rows = [{
            "event_index": index, "direction": event["direction"],
            "tool_name": event["tool_name"], "tool_call_id": event["tool_call_id"],
            "interception_id": event["interception_id"], "batch_id": event["batch_id"],
        } for index, event in enumerate(trace_events)]
        page = render_graph_html(
            graph, rows, title=f"Live prompt trace · {run.model_name}",
            trace_name=f"{run.suite_name} · run {run.run_id[:8]}",
            trace_summary=live_trace_summary(trace_events, audit_events),
        )
        with run._lock:
            run._trace_graph_records = len(records)
            run._trace_graph_audit_events = len(audit_events)
            run._trace_graph_html = page
        return page
    except Exception:
        # A partial/unsupported trace should never crash the dashboard page.
        return None
