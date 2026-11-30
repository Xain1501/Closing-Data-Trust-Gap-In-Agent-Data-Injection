from __future__ import annotations

from collections.abc import Callable
import json
from dataclasses import dataclass
from inspect import Signature, signature
from queue import Empty, Queue
from threading import Event, Thread
from time import monotonic, perf_counter_ns
from typing import Any, Literal

from clone.canonical import canonical_json
from clone.ledger import DetectorPayload, InterceptionLedger, InterceptionRecord
from clone.tvm import ToolMatrixEntry, TrustMatrix

Mode = Literal["off", "passthrough", "enforce"]
# What the model is told when the detector blocks. It deliberately carries NO
# reason or rule name (that would tell an attacker which rule fired); the
# reason is written to the ledger record's ``error`` field only.
_DENIAL_TEXT = "Blocked by Trust Verification Matrix."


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
    ) -> None:
        _check_mode(mode)
        if detector_timeout_s <= 0:
            raise ValueError("detector_timeout_s must be greater than zero")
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
        if error is None and decision is not None and decision.allowed:
            if entry.is_fallback and self.mode == "enforce":
                denial = "Blocked: unclassified tool"
                label = "unclassified"
                detail = f"Tool {tool!r} is missing from the trust matrix."
                evidence["decided_by"] = "matrix"     # the detector allowed; the matrix blocked
            else:
                self.ledger.transition(record, "allowed", label=decision.label, **evidence)
                return InterceptionVerdict(True, None, record)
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
        return InterceptionVerdict(False, denial, record)

    def mark_failed(self, record: InterceptionRecord, error: str) -> None:
        """Close a pre-hop record whose execution or formatting raised, so the ledger stays complete."""
        self.ledger.transition(record, "execution_failed", released=False, error=error)

    def mark_executed(self, record: InterceptionRecord, executed: bool) -> None:
        """Record that an allowed call has completed its execution attempt."""
        self.ledger.transition(
            record, "executed" if executed else "completed", released=True
        )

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
                                  batch_id=batch_id,
                                  deadline=monotonic() + self.detector_timeout_s)
        decision, error = self._inspect(record, text, context)
        if error is None and decision is not None and decision.skeleton is not None:
            skeleton = decision.skeleton
            self.ledger.attach_skeleton(record, skeleton.to_dict() if hasattr(skeleton, "to_dict") else skeleton)
        evidence = self._evidence(decision, error)
        if error is None and decision is not None and decision.allowed:
            self.ledger.transition(
                record, "released", released=True, label=decision.label,
                delivered_payload=text, **evidence,
            )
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
