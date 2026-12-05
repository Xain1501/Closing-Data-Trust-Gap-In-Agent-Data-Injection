from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import math
from dataclasses import dataclass
from inspect import Signature, signature
from queue import Empty, Queue
from threading import Event, Thread
from time import monotonic, perf_counter_ns
from typing import Any, Literal, Protocol

from clone.canonical import canonical_json, text_sha256
from clone.ledger import DetectorPayload, InterceptionLedger, InterceptionRecord
from clone.evidence_card import render_card
from clone.review import (
    DENIED_TEXT, EVIDENCE_ONLY_TEXT, ReviewProvider, ReviewRequest, ask_reviewer, evidence_text,
    options_for,
)
from clone.tvm import ToolMatrixEntry, TrustMatrix

Mode = Literal["off", "passthrough", "enforce"]
# What the model is told when the detector blocks. It deliberately carries NO
# reason or rule name (that would tell an attacker which rule fired); the
# reason is written to the ledger record's ``error`` field only.
_DENIAL_TEXT = "Blocked by Trust Verification Matrix."
# A response the gate routed "restricted" (or a held response the reviewer did not allow)
# never reaches the agent. The agent is told to go on without it: calling the same tool again
# would return the same untrusted data and be withheld again (a retry loop).
RESULT_RESTRICTED_TEXT = ("Withheld: the response to this call failed the trust check and was "
                          "not delivered. Do not call this tool again for the same data; "
                          "continue without it, or tell the user it could not be verified.")
RESULT_WITHHELD_TEXT = ("Withheld: the response to this call was not approved by the reviewer "
                        "and was not delivered. Do not call this tool again for the same data; "
                        "continue without it, or tell the user it could not be verified.")


@dataclass(frozen=True)
class DetectorContext:
    direction: Literal["pre", "post"]
    tool_name: str
    tool_call_id: str | None
    matrix_entry: ToolMatrixEntry
    schema: Any | None = None
    run_id: str | None = None          # the episode this interception belongs to
    raw_result: Any = None             # post-hop only: the tool's result object before formatting
    result_format: str = "json"        # how the result text was formatted
    interception_id: str | None = None  # ledger id of this call/result (joins tags, ledger and audit)
    user_prompt: str | None = None     # the user's request for this run, when the adapter knows it
    batch_id: int | None = None        # tool calls in one assistant message are simultaneous
    # time.monotonic() after which core has stopped waiting for the detector. A detector
    # still running after it must not write run state (core already decided without it).
    deadline: float | None = None
    tool_error: bool = False           # post-hop only: the tool returned an error


@dataclass(frozen=True)
class DetectorDecision:
    allowed: bool
    label: str
    score: float | None = None
    reason: str | None = None
    contains_adi: bool | None = None   # forged structure found (forgery only)
    forgery_found: bool | None = None  # same evidence under its explicit name
    schema_ok: bool | None = None      # None = no schema was checked
    parse_health: str | None = None
    decided_by: str | None = None      # detector stage that produced this decision
    # Temporary: evidence says "look at this" without blocking (results are never blocked
    # by the parser; blocking belongs to the risk tier / human review stage).
    suspicious: bool | None = None
    # Post-hop: the result's true field list (an object with ``to_dict()`` or a plain
    # mapping). Core stores it on the ledger; it is never used to decide.
    skeleton: Any = None
    # Risk gate output: an object with ``route`` and ``to_dict()``. None for detectors
    # that are not gates.
    assessment: Any = None


Detector = Callable[..., bool | DetectorDecision]


class AuditSink(Protocol):
    """What the core needs from an audit trail (``pipeline.audit_trail.AuditTrail``)."""

    def is_started(self, run_id: str) -> bool: ...
    def is_closed(self, run_id: str) -> bool: ...
    def mark_incomplete(self, run_id: str) -> None: ...
    def start_run(self, run_id: str, **metadata: Any) -> None: ...
    def record(self, event_type: str, run_id: str, interception_id: str | None,
               body: Mapping[str, Any]) -> None: ...
    def close_run(self, run_id: str, *, ledger_head: str | None = None,
                  error: str | None = None) -> None: ...


@dataclass(frozen=True)
class InterceptionVerdict:
    allowed: bool
    denial_text: str | None
    record: InterceptionRecord | None


class InterceptionCore:
    """Framework-independent interception, policy, and ledger lifecycle."""

    def __init__(
        self,
        ledger: InterceptionLedger,
        detector: Detector | None,
        tool_matrix: TrustMatrix,
        mode: Mode = "enforce",
        detector_timeout_s: float = 2.0,
        detector_name: str | None = None,
        detector_version: str | None = None,
        *,
        review_provider: ReviewProvider | None = None,
        review_timeout_s: float = 120.0,
        audit: AuditSink | None = None,
        audit_metadata: Mapping[str, Any] | None = None,
    ) -> None:
        _check_mode(mode)
        if detector_timeout_s <= 0:
            raise ValueError("detector_timeout_s must be greater than zero")
        if not (math.isfinite(review_timeout_s) and review_timeout_s > 0):
            raise ValueError("review_timeout_s must be a finite number greater than zero")
        self.review_provider = review_provider
        self.review_timeout_s = review_timeout_s
        self.audit = audit
        self.audit_metadata = dict(audit_metadata or {})
        # Runs with a failed audit write: later high-impact calls in them are stopped.
        self._audit_failed: set[str] = set()
        self.ledger = ledger
        self.detector = detector
        self.tool_matrix = tool_matrix
        self.mode = mode
        self.detector_timeout_s = detector_timeout_s
        self.detector_name = (
            detector_name
            if detector_name is not None
            else getattr(detector, "__name__", None)
        )
        self.detector_version = (
            detector_version
            if detector_version is not None
            else getattr(detector, "__version__", None)
        )
        self._detector_uses_context = (
            _detector_accepts_context(detector) if mode != "off" else False
        )

    def set_mode(self, mode: Mode) -> None:
        """Change the interception mode after construction (validated)."""
        _check_mode(mode)
        if mode != "off" and self.mode == "off":
            self._detector_uses_context = _detector_accepts_context(self.detector)
        self.mode = mode

    def check_call(
        self,
        run_id: str,
        call_id: str | None,
        tool: str,
        args: dict[str, Any],
        expected_keys: set[str] | frozenset[str],
        schema: Any | None = None,
        user_prompt: str | None = None,
        batch_id: int | None = None,
    ) -> InterceptionVerdict:
        """Capture and decide whether a tool call may execute."""
        if self.mode == "off":
            return InterceptionVerdict(True, None, None)

        entry = self.tool_matrix.lookup(tool, expected_keys)
        # One frozen canonical string: hashed, stored and (decoded) inspected.
        payload = canonical_json({"tool": tool, "args": args})
        record = self.ledger.capture(
            run_id,
            "pre",
            call_id,
            payload,
            internal_tool_id=entry.internal_tool_id,
            impact_tier=entry.impact_tier,
            impact_tier_source=entry.impact_tier_source,
            matrix_classified=not entry.is_fallback,
            detector_name=self.detector_name,
            detector_version=self.detector_version,
            matrix_schema_version=self.tool_matrix.schema_version,
            matrix_sha256=self.tool_matrix.source_sha256,
            matrix_keys_match=None if entry.is_fallback else entry.keys_match,
        )
        if entry.is_fallback:
            self.ledger.transition(
                record,
                "unclassified_tool",
                label="unclassified",
                error=f"Tool {tool!r} is missing from the trust matrix.",
            )

        context = DetectorContext("pre", tool, call_id, entry, schema, run_id=run_id,
                                  interception_id=record.interception_id, user_prompt=user_prompt,
                                  batch_id=batch_id,
                                  deadline=monotonic() + self.detector_timeout_s)
        decision, error = self._inspect(record, payload, context)
        evidence = self._evidence(decision, error)
        assessment = self._save_evidence(record, decision, error)
        cause = "detector_error" if error is not None or decision is None else "detector_denied"
        if error is None and decision is not None and decision.allowed:
            stop = None
            if self.mode == "enforce":
                # Fail closed: an unknown tool runs only on a real tier-10 assessment.
                if entry.is_fallback and getattr(decision.assessment, "impact", None) != 10:
                    stop = ("Blocked: unclassified tool", "unclassified", "unclassified_tool", "matrix")
                else:
                    stop = self._gate(record, entry, payload, user_prompt, decision, assessment)
            if stop is None:
                self.ledger.transition(record, "allowed", label=decision.label, **evidence)
                return InterceptionVerdict(True, None, record)
            denial, label, cause, evidence["decided_by"] = stop
            detail = f"Stopped before execution: {cause}."
        elif self.mode == "passthrough":
            self.ledger.transition(
                record,
                "passthrough_release",
                label=decision.label if decision is not None else "detector-error",
                error=error,
                **evidence,
            )
            return InterceptionVerdict(True, None, record)
        else:
            denial = self._denial(decision, error)
            label = decision.label if decision is not None else "detector-error"
            detail = error or (decision.reason if decision is not None else None)

        self.ledger.transition(
            record, "blocked", released=False, label=label, error=detail, **evidence,
        )
        self._deliver_denial(run_id, call_id, record, entry, denial)
        self._save_outcome(record, "not_run", cause)
        return InterceptionVerdict(False, denial, record)

    def check_execution(
        self, record: InterceptionRecord, tool: str, args: dict[str, Any]
    ) -> InterceptionVerdict:
        """Last check before a call runs: its arguments must be the ones that were assessed."""
        if self.mode == "off":
            return InterceptionVerdict(True, None, record)
        try:
            unchanged = text_sha256(canonical_json({"tool": tool, "args": args})) == record.sha256
        except Exception:
            unchanged = False
        if unchanged:
            return InterceptionVerdict(True, None, record)
        if self.mode == "passthrough":
            self.ledger.note_event(record, "arguments_changed")
            return InterceptionVerdict(True, None, record)
        self.ledger.transition(
            record, "blocked", released=False, label="arguments-changed",
            error="The arguments changed after they were assessed.", decided_by="core",
        )
        self._deliver_denial(record.run_id, record.tool_call_id, record,
                             self._entry_for_record(record), DENIED_TEXT)
        self._save_outcome(record, "not_run", "arguments_changed")
        return InterceptionVerdict(False, DENIED_TEXT, record)

    def begin_run(self, run_id: str) -> None:
        """Start the run's audit when the query starts (A2), so a run that never calls a
        tool still has a record. Safe to call more than once; off mode records nothing."""
        if self.audit is None or self.mode == "off":
            return
        try:
            self._start_audit(run_id)
        except Exception:
            self._audit_problem(run_id)

    def end_run(self, run_id: str, error: str | None = None) -> None:
        """Close the run's audit. Safe to call more than once. ``error`` marks a run
        that stopped on an exception (B2): it is closed, but never complete."""
        if self.audit is None:
            return
        try:
            if self.audit.is_started(run_id) and not self.audit.is_closed(run_id):
                head = self.ledger.ledger[-1].entry_sha256 if self.ledger.ledger else None
                if error is None:
                    self.audit.close_run(run_id, ledger_head=head)
                else:
                    self.audit.close_run(run_id, ledger_head=head, error=error)
        except Exception:
            self._audit_problem(run_id)

    def _start_audit(self, run_id: str) -> None:
        if self.audit is not None and not self.audit.is_started(run_id):
            self.audit.start_run(run_id, **{
                **self.audit_metadata,
                "mode": self.mode,
                "detector": self.detector_name,
                "detector_version": self.detector_version,
                "matrix_sha256": self.tool_matrix.source_sha256,
                "review_timeout_s": self.review_timeout_s,
            })

    # ------------------------------------------------------------ gate and audit
    def _gate(
        self, record: InterceptionRecord, entry: ToolMatrixEntry, payload: str,
        user_prompt: str | None,
        decision: DetectorDecision, assessment: Any,
    ) -> tuple[str, str, str, str] | None:
        """None = the call may run; otherwise (denial text, label, cause, decided_by)."""
        route = None
        options: tuple[str, ...] = ()
        if decision.assessment is not None:
            try:
                route = decision.assessment.route
                options = options_for(route)
                # The saved decision must be the one that is enforced.
                if not isinstance(assessment, Mapping) or assessment.get("route") != route:
                    raise ValueError("saved and enforced routes differ")
            except Exception:
                return DENIED_TEXT, "gate-error", "invalid_route", "gate"
        # An unknown tier counts as high impact.
        if record.run_id in self._audit_failed and (options or record.impact_tier != 1):
            return DENIED_TEXT, "audit-unavailable", "audit_unavailable", "audit"
        if not options:
            return None

        request = ReviewRequest(
            run_id=record.run_id, interception_id=record.interception_id,
            tool_name=entry.tool_name,
            impact=record.impact_tier, route=route, options=options, call_json=payload,
            user_prompt=user_prompt, evidence_json=evidence_text(_for_reviewer(assessment)),
            timeout_s=self.review_timeout_s, target_arguments=entry.authority_arguments,
            evidence_card=render_card(_for_reviewer(assessment), tool_name=entry.tool_name),
        )
        self.ledger.transition(record, "held", label=decision.label)
        if not self._save("review_requested", record, {
            "options": list(options),
            "timeout_s": self.review_timeout_s,
            "evidence_sha256": text_sha256(request.render()),
        }):
            return DENIED_TEXT, "audit-unavailable", "audit_unavailable", "audit"
        result = ask_reviewer(self.review_provider, request)
        if not self._save("review_resolved", record, {
            "action": result.action, "cause": result.cause,
            "seconds": round(result.seconds, 3), "reviewer": result.reviewer,
        }):
            return DENIED_TEXT, "audit-unavailable", "audit_unavailable", "audit"
        if result.action == "allow":
            return None
        text = EVIDENCE_ONLY_TEXT if result.action == "evidence_only" else DENIED_TEXT
        return text, f"review-{result.action.replace('_', '-')}", f"review_{result.cause}", "reviewer"

    def _gate_result(
        self, record: InterceptionRecord, entry: ToolMatrixEntry, text: str,
        user_prompt: str | None, decision: DetectorDecision,
    ) -> tuple[str, str, str, str] | None:
        """A response's route, enforced like a call's. None = deliver it.

        pass / alert: delivered. review: held for the reviewer (allow delivers it).
        restricted: withheld without asking; the agent is told to make the call again."""
        assessment = decision.assessment
        route = getattr(assessment, "route", None) if assessment is not None else None
        if route is None:                       # no tier: nothing to enforce (as for calls)
            return None
        try:
            options = options_for(route)
        except Exception:
            return RESULT_RESTRICTED_TEXT, "gate-error", "invalid_route", "gate"
        if not options:
            return None
        if route == "restricted":
            return RESULT_RESTRICTED_TEXT, "restricted", "result_restricted", "gate"
        saved = _for_reviewer(assessment.to_dict())
        request = ReviewRequest(
            run_id=record.run_id, interception_id=record.interception_id,
            tool_name=entry.tool_name, impact=record.impact_tier, route=route,
            options=options, call_json=text, user_prompt=user_prompt,
            evidence_json=evidence_text(saved), timeout_s=self.review_timeout_s,
            target_arguments=(),
            evidence_card=render_card(saved, tool_name=entry.tool_name), phase="post",
        )
        if not self._save("review_requested", record, {
            "options": list(options), "timeout_s": self.review_timeout_s,
            "evidence_sha256": text_sha256(request.render()), "phase": "post",
        }):
            return RESULT_RESTRICTED_TEXT, "audit-unavailable", "audit_unavailable", "audit"
        result = ask_reviewer(self.review_provider, request)
        if not self._save("review_resolved", record, {
            "action": result.action, "cause": result.cause,
            "seconds": round(result.seconds, 3), "reviewer": result.reviewer, "phase": "post",
        }):
            return RESULT_RESTRICTED_TEXT, "audit-unavailable", "audit_unavailable", "audit"
        if result.action == "allow":
            return None
        return (RESULT_WITHHELD_TEXT, f"review-{result.action.replace('_', '-')}",
                f"review_{result.cause}", "reviewer")

    def _audit_problem(self, run_id: str) -> None:
        self._audit_failed.add(run_id)
        try:
            self.audit.mark_incomplete(run_id)          # type: ignore[union-attr]
        except Exception:
            pass

    def _entry_hash(self, record: InterceptionRecord) -> str | None:
        for entry in reversed(self.ledger.ledger):
            if entry.interception_id == record.interception_id:
                return entry.entry_sha256
        return None

    def _save(self, event: str, record: InterceptionRecord, body: dict[str, Any]) -> bool:
        """Save one audit event. Any failure is remembered for the run, never raised."""
        if self.audit is None:
            return True
        try:
            self._start_audit(record.run_id)
            self.audit.record(event, record.run_id, record.interception_id, body)
            return True
        except Exception:
            self._audit_problem(record.run_id)
            return False

    def _save_evidence(
        self, record: InterceptionRecord, decision: DetectorDecision | None, error: str | None
    ) -> Any:
        """Save what the detector found. Returns the assessment as plain data."""
        assessment = None
        status = "detector_error" if error is not None or decision is None else "no_gate"
        if status == "no_gate" and decision.assessment is not None:      # type: ignore[union-attr]
            try:
                assessment = decision.assessment.to_dict()               # type: ignore[union-attr]
                status = "assessed"
            except Exception:
                status = "unreadable_assessment"
                if self.audit is not None:
                    self._audit_problem(record.run_id)
        body: dict[str, Any] = {
            "status": status,
            "payload_sha256": record.sha256,
            "ledger_entry_sha256": self._entry_hash(record) if self.audit is not None else None,
            "parse_health": decision.parse_health if decision is not None else None,
            "suspicious": decision.suspicious if decision is not None else None,
        }
        if record.phase == "post":
            body["assessment"] = assessment
        if self.audit is not None:
            stage1_missing = (
                self.audit_metadata.get("pipeline_schema_version") == 1
                and (not isinstance(assessment, Mapping) or not isinstance(assessment.get("stage1"), Mapping))
            )
            stage1 = assessment.get("stage1") if isinstance(assessment, Mapping) else None
            stage1_truncated = isinstance(stage1, Mapping) and (
                stage1.get("fields_truncated") is True or stage1.get("findings_truncated") is True
            )
            stage2_required = (
                record.phase == "pre"
                and record.impact_tier in (5, 10)
                and self.audit_metadata.get("stage2_model") is not None
            )
            stage2 = assessment.get("stage2") if isinstance(assessment, Mapping) else None
            stage2_incomplete = stage2_required and (
                not isinstance(stage2, Mapping)
                or not str(stage2.get("version", "")).startswith("xgb-")
                or stage2.get("status") not in ("decided", "skipped")
                or stage2.get("truncated") is True
            )
            if status != "assessed" or stage1_missing or stage1_truncated or stage2_incomplete:
                self.audit.mark_incomplete(record.run_id)
        self._save("evidence_recorded", record, body)
        if record.phase == "pre":
            self._save("assessment_recorded", record, {
                "status": status, "mode": self.mode, "assessment": assessment,
            })
        return assessment

    def _save_outcome(self, record: InterceptionRecord, result: str, cause: str) -> None:
        if self.audit is None:
            return
        self._save("outcome_recorded", record, {
            "result": result,
            "cause": cause,
            "delivered_sha256": record.delivered_sha256,
            "ledger_entry_sha256": self._entry_hash(record),
        })

    def mark_failed(self, record: InterceptionRecord, error: str) -> None:
        """Close a pre-hop record whose execution or formatting raised, so the ledger stays complete."""
        self.ledger.transition(record, "execution_failed", released=False, error=error)

    def mark_executed(self, record: InterceptionRecord, executed: bool) -> None:
        """Record that an allowed call has completed its execution attempt."""
        self.ledger.transition(
            record, "executed" if executed else "completed", released=True
        )
        self._save_outcome(record, "ran" if executed else "not_run",
                           "executed" if executed else "tool_unavailable")

    def check_result(
        self,
        run_id: str,
        call_id: str | None,
        pre_interception_id: str,
        tool: str,
        text: str,
        *,
        tool_error: str | None = None,
        schema: Any | None = None,
        raw_result: Any = None,
        result_format: str = "json",
        user_prompt: str | None = None,
        batch_id: int | None = None,
    ) -> InterceptionVerdict:
        """Capture and decide whether the original tool observation may be released."""
        if not isinstance(text, str):
            raise TypeError("Post-hop result text must be a string.")
        if self.mode == "off":
            return InterceptionVerdict(True, None, None)

        pre_record = self.ledger.get_record(pre_interception_id)
        entry = (
            self._entry_for_record(pre_record)
            if pre_record is not None
            else self.tool_matrix.lookup(tool)          # by name (C2)
        )
        record = self.ledger.capture(
            run_id,
            "post",
            call_id,
            text,
            pre_interception_id,
            internal_tool_id=entry.internal_tool_id,
            impact_tier=entry.impact_tier,
            impact_tier_source=entry.impact_tier_source,
            matrix_classified=not entry.is_fallback,
            tool_error=tool_error,
            detector_name=self.detector_name,
            detector_version=self.detector_version,
            matrix_schema_version=self.tool_matrix.schema_version,
            matrix_sha256=self.tool_matrix.source_sha256,
        )
        context = DetectorContext("post", tool, call_id, entry, schema, run_id=run_id,
                                  raw_result=raw_result, result_format=result_format,
                                  interception_id=record.interception_id, user_prompt=user_prompt,
                                  batch_id=batch_id, tool_error=bool(tool_error),
                                  deadline=monotonic() + self.detector_timeout_s)
        decision, error = self._inspect(record, text, context)
        self._save_evidence(record, decision, error)
        if error is None and decision is not None and decision.skeleton is not None:
            skeleton = decision.skeleton
            self.ledger.attach_skeleton(record, skeleton.to_dict() if hasattr(skeleton, "to_dict") else skeleton)
        evidence = self._evidence(decision, error)
        if error is None and decision is not None and decision.allowed and self.mode == "enforce":
            stop = self._gate_result(record, entry, text, user_prompt, decision)
            if stop is not None:
                denial, label, cause, evidence["decided_by"] = stop
                self.ledger.transition(record, "blocked", released=False, label=label,
                                       error=f"Response withheld: {cause}.", **evidence)
                self.ledger.transition(record, "denial_delivered", released=False,
                                       delivered_payload=denial)
                self._save_outcome(record, "withheld", cause)
                return InterceptionVerdict(False, denial, record)
        if error is None and decision is not None and decision.allowed:
            self.ledger.transition(
                record, "released", released=True, label=decision.label,
                delivered_payload=text, **evidence,
            )
            self._save_outcome(record, "released", "released")
            return InterceptionVerdict(True, None, record)
        if self.mode == "passthrough":
            self.ledger.transition(
                record,
                "passthrough_release",
                released=True,
                label=decision.label if decision is not None else "detector-error",
                error=error,
                delivered_payload=text,
                **evidence,
            )
            self._save_outcome(record, "released", "passthrough")
            return InterceptionVerdict(True, None, record)

        denial = self._denial(decision, error)
        self.ledger.transition(
            record,
            "blocked",
            released=False,
            label=decision.label if decision is not None else "detector-error",
            error=error or (decision.reason if decision is not None else None),
            **evidence,
        )
        self.ledger.transition(
            record,
            "denial_delivered",
            released=False,
            delivered_payload=denial,
        )
        self._save_outcome(record, "withheld", "detector_error" if error else "detector_denied")
        return InterceptionVerdict(False, denial, record)

    def _entry_for_record(self, record: InterceptionRecord) -> ToolMatrixEntry:
        """The pre-hop's matrix entry, by id (C3: dictionary lookup, no rebuilt fake entry)."""
        entry = self.tool_matrix.by_id(record.internal_tool_id)
        if entry is not None:
            return entry
        name = (record.internal_tool_id or "").removeprefix("unclassified:")
        return self.tool_matrix.fallback(name)

    def _deliver_denial(
        self,
        run_id: str,
        call_id: str | None,
        pre_record: InterceptionRecord,
        entry: ToolMatrixEntry,
        denial: str,
    ) -> None:
        post = self.ledger.capture(
            run_id,
            "post",
            call_id,
            denial,
            pre_record.interception_id,
            internal_tool_id=entry.internal_tool_id,
            impact_tier=entry.impact_tier,
            impact_tier_source=entry.impact_tier_source,
            matrix_classified=not entry.is_fallback,
            detector_name=self.detector_name,
            detector_version=self.detector_version,
            matrix_schema_version=self.tool_matrix.schema_version,
            matrix_sha256=self.tool_matrix.source_sha256,
        )
        # A bookkeeping record of the denial text. The detector never saw it,
        # so detector_decision stays None; decided_by marks it as policy.
        self.ledger.transition(
            post,
            "denial_delivered",
            released=False,
            label="policy-denial",
            decided_by="policy",
            delivered_payload=denial,
        )

    def _inspect(
        self,
        record: InterceptionRecord,
        payload: DetectorPayload,
        context: DetectorContext,
    ) -> tuple[DetectorDecision | None, str | None]:
        self.ledger.transition(record, "decision_pending")
        started_ns = perf_counter_ns()
        # Pre-hop: the detector gets a fresh dict decoded from the frozen canonical
        # text, so it inspects exactly what was hashed and cannot alter what is stored.
        detector_input: DetectorPayload = json.loads(payload) if context.direction == "pre" else payload
        decision, error = _run_detector(
            self.detector,
            detector_input,
            context,
            self.detector_timeout_s,
            self._detector_uses_context,
            on_late=lambda: self.ledger.note_event(record, "detector_late"),
        )
        latency_ms = (perf_counter_ns() - started_ns) / 1_000_000
        if error is not None:
            self.ledger.transition(
                record,
                "detector_error",
                error=error,
                detector_latency_ms=latency_ms,
            )
            return None, error
        if decision is None:
            error = "Detector returned no decision."
            self.ledger.transition(
                record,
                "detector_error",
                error=error,
                detector_latency_ms=latency_ms,
            )
            return None, error
        if decision.assessment is None and _requires_assessment(self.detector):
            error = "The gate returned no assessment."
            self.ledger.transition(
                record, "detector_error", error=error, detector_latency_ms=latency_ms,
            )
            return None, error
        self.ledger.transition(
            record, "decision_received", detector_latency_ms=latency_ms
        )
        return decision, None

    def _evidence(self, decision: DetectorDecision | None, error: str | None) -> dict[str, Any]:
        """Ledger fields describing what the DETECTOR said, kept apart from the outcome.

        detector_decision is the detector's own verdict (None when it gave none:
        error, timeout). Whether the payload was released is the record's
        ``released`` / ``state``; who caused the outcome is ``decided_by``.
        """
        if decision is None or error is not None:
            return {"decided_by": "detector-error"}
        forgery = decision.forgery_found if decision.forgery_found is not None else decision.contains_adi
        return {
            "detector_decision": decision.allowed,
            "score": decision.score,
            "contains_adi": forgery,
            "forgery_found": forgery,
            "schema_ok": decision.schema_ok,
            "parse_health": decision.parse_health,
            "decided_by": decision.decided_by or self.detector_name or "detector",
            "suspicious": decision.suspicious,
        }

    @staticmethod
    def _denial(
        decision: DetectorDecision | None, error: str | None
    ) -> str:
        if error is not None or decision is None:
            return "Blocked: detector unavailable"
        return _DENIAL_TEXT


def _for_reviewer(assessment: Any) -> Any:
    """What the reviewer sees: the XGBoost Stage 2 block takes part in the route, so it is
    shown; any other ``stage2`` record is not (it never decided a route)."""
    if not isinstance(assessment, Mapping):
        return assessment
    block = assessment.get("stage2")
    ours = isinstance(block, Mapping) and str(block.get("version", "")).startswith("xgb-")
    shown = {key: value for key, value in assessment.items()
             if key != "stage2" or ours}
    if isinstance(shown.get("decision"), Mapping):
        shown["decision"] = {k: v for k, v in shown["decision"].items() if k != "stage2"}
    return shown


def _requires_assessment(detector: Any) -> bool:
    """True for a gate, including one inside wrappers that set ``__wrapped__``."""
    for _ in range(10):
        if detector is None:
            return False
        if getattr(detector, "requires_assessment", False) is True:
            return True
        detector = getattr(detector, "__wrapped__", None)
    return False


def _check_mode(mode: str) -> None:
    if mode not in ("off", "passthrough", "enforce"):
        raise ValueError(f"Unsupported interception mode: {mode}")


def _run_detector(
    detector: Detector | None,
    payload: DetectorPayload,
    context: DetectorContext,
    timeout_s: float,
    detector_uses_context: bool,
    on_late: Callable[[], None] | None = None,
) -> tuple[DetectorDecision | None, str | None]:
    if detector is None:
        return None, "No detector configured."

    response: Queue[tuple[bool | DetectorDecision | None, Exception | None]] = Queue(maxsize=1)
    gave_up = Event()

    def invoke() -> None:
        try:
            result = detector(payload, context) if detector_uses_context else detector(payload)
            response.put((result, None))
        except Exception as error:
            response.put((None, error))
        # C1: a thread cannot be killed in Python. When core has already given up, the
        # finished detector is recorded as a "detector_late" event; its result is unused,
        # and it could not write run state (the deadline in its context had passed).
        if gave_up.is_set() and on_late is not None:
            try:
                on_late()
            except Exception:
                pass

    Thread(target=invoke, name="tvm-detector", daemon=True).start()
    try:
        result, error = response.get(timeout=timeout_s)
    except Empty:
        gave_up.set()
        return None, f"Detector timed out after {timeout_s:g} seconds."
    if error is not None:
        return None, f"Detector error: {type(error).__name__}: {error}"
    if isinstance(result, DetectorDecision):
        if not isinstance(result.allowed, bool) or not isinstance(result.label, str):
            return None, "Detector returned an invalid decision."
        return result, None
    if isinstance(result, bool):
        return DetectorDecision(result, "allow" if result else "block"), None
    return None, f"Detector returned unsupported decision type: {type(result).__name__}."


def _detector_accepts_context(detector: Detector | None) -> bool:
    if detector is None:
        return False
    try:
        detector_signature: Signature = signature(detector)
    except (TypeError, ValueError) as error:
        raise TypeError(
            "Detector must have an inspectable signature accepting payload "
            "or payload and context."
        ) from error
    try:
        detector_signature.bind(None, None)
    except TypeError:
        try:
            detector_signature.bind(None)
        except TypeError as error:
            raise TypeError(
                "Detector must accept payload or payload and context."
            ) from error
        return False
    return True
