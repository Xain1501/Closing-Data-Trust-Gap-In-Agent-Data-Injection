# NOTE (gate-policy-7 refactor, 2026-12): this module still uses the gate-policy-6 view
# of lineage (grounded = USER_MATCH | SYSTEM_LINK; RUN_LINK read as EXTERNAL_LINK) and the
# old feature set. It is intentionally unchanged until the Stage 2 / WL retrain
# (docs/STAGE2_RETRAIN_PLAN.md). Do not align it with policy 7 without retraining.
"""Stage 2 in the live run, in shadow mode.

``Stage2Shadow`` is a drop-in replacement for ``GateDetector``: pass it to the executor
instead. The gate runs exactly as before and makes every decision. For each tier 5 or
10 call, stage 2 also scores the call (``Session`` -> ``Stage2Model.score_row`` ->
``risk.combine``) and the result is attached to the assessment as ``stage2``. It is
saved in the audit log and the ledger, and left out of what reviewers see.
After parsing and tagging, the session prepares the Stage 2 trace and graph features
while the gate completes its Stage 1 assessment. Stage 2 scoring waits for both.

Shadow mode is enforced in three places: ``combine`` is always called with
``approved=False``, ``load_verified`` refuses approved models, and the audit
recalculates every route from the rule evidence alone, so a route stage 2 changed would
show up as a mismatch.

Any stage 2 problem is logged as ``status="error"`` and the gate decides alone. A gate
error is raised as before. A run whose session failed or was dropped is not scored
again, because its history would be incomplete.
"""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
from threading import RLock
from typing import Any, Protocol

from clone.core import DetectorContext, DetectorDecision
from pipeline import debug_trace
from pipeline.gate_detector import Stage2Record
from pipeline.gate_policy import POLICY_VERSION, Reason
from stage2.risk import combine
from stage2.session import Session, _RecordingGate, view_row

SCORED = (5, 10)
MODELS = Path(__file__).resolve().parents[2] / "models" / "stage2"
HASHES = "model_hashes.json"        # model folder name -> the model hash the team reviewed
_AUDIT_FEATURE_LIMIT = 512
_AUDIT_TRACE_LIMIT = 200
_TRACE_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="stage2-trace")


class ShadowModel(Protocol):
    model_sha256: str
    theta: float

    def score_row(self, row: dict[str, Any]) -> tuple[float, dict[str, float]]: ...


class Stage2Shadow:
    """The gate, plus stage 2 scores that are logged and never used."""

    requires_assessment = True          # the core fails closed if no assessment comes back

    def __init__(self, model: ShadowModel | None, profile: str = "balanced", *, max_runs: int = 1024) -> None:
        if max_runs < 1:
            raise ValueError("max_runs must be positive")
        self.model, self.profile, self.max_runs = model, profile, max_runs
        self.gate = _RecordingGate(profile, max_runs=max_runs)
        self._sessions: OrderedDict[str, Session] = OrderedDict()
        self._failed: OrderedDict[str, str] = OrderedDict()     # run id -> why it is not scored
        self._lock = RLock()
        self.__name__ = "gate_detector"
        self.__version__ = POLICY_VERSION

    def __call__(self, payload: Any, context: DetectorContext | None = None) -> DetectorDecision:
        if context is None:
            raise ValueError("Gate detector requires interception context.")
        with self._lock:
            if self.model is None or not context.run_id:
                return self.gate(payload, context)
            run = context.run_id
            if run in self._failed:
                return self._with(self.gate(payload, context), self._error(self._failed[run]))
            session = self._session(run)
            session.last_decision = None
            try:
                view = session.call(payload, context) if context.direction == "pre" else None
                if view is None:
                    session.result(payload, context)
            except Exception as error:
                decision = session.last_decision
                if decision is None:
                    raise                                    # the gate itself failed
                self._fail(run, f"the stage 2 session failed: {type(error).__name__}")
                return self._with(decision, self._error(self._failed[run]))
            decision = session.last_decision
            return decision if view is None else self._with(decision, self._score(view, session))

    def end_run(self, run_id: str) -> bool:
        with self._lock:
            self._sessions.pop(run_id, None)
            self._failed.pop(run_id, None)
            return self.gate.end_run(run_id)

    def note_answer_check(self, run_id: str, matches: int) -> None:
        """Record answer-check matches for the run (features_v3 answer_flagged_before).
        Not called by the answer check yet: until it is, the input stays 0 live, as offline."""
        with self._lock:
            session = self._sessions.get(run_id)
            if session is not None:
                session.note_answer_check(matches)

    def get_run_state(self, run_id: str) -> Any:
        return self.gate.get_run_state(run_id)

    # ------------------------------------------------------------------ helpers
    def _session(self, run_id: str) -> Session:
        if run_id in self._sessions:
            self._sessions.move_to_end(run_id)
            return self._sessions[run_id]
        while len(self._sessions) >= self.max_runs:
            oldest, _ = self._sessions.popitem(last=False)
            self._fail(oldest, "the run's stage 2 session was dropped to save memory")
        session = self._sessions[run_id] = Session(gate=self.gate, trace_executor=_TRACE_EXECUTOR)
        return session

    def _fail(self, run_id: str, why: str) -> None:
        self._sessions.pop(run_id, None)
        self._failed[run_id] = why
        while len(self._failed) > self.max_runs:
            self._failed.popitem(last=False)

    def _error(self, why: str) -> Stage2Record:
        return Stage2Record("error", model_sha256=getattr(self.model, "model_sha256", None), error=why)

    def _score(self, view: Any, session: Session | None = None) -> Stage2Record:
        model = self.model
        assert model is not None
        try:
            judged: list[str] = []
            judged_argument: str | None = None
            argument_scores: dict[str, float] | None = None
            if getattr(model, "per_argument", False):
                # v3 model: one row per authority argument (stage2.features_v3), as in training
                # where a row judges one argument. The call's P is the highest; the winning
                # argument's name (never its value) is the first audit trace line.
                if session is None:
                    raise ValueError("a per-argument model needs the session")
                from stage2.features_v3 import argument_rows
                scored = [(row, *model.score_row(row)) for row in argument_rows(session, view)]
                row, p, scores = max(scored, key=lambda item: item[1])
                judged_argument = row["argument"]
                argument_scores = {r["argument"] or "(none)": float(q) for r, q, _ in scored}
                judged = [f"stage 2 judged argument: {row['argument'] or '(none)'} "
                          f"(highest P of {len(scored)}: " + ", ".join(
                              f"{r['argument'] or '(none)'}={q:.4f}" for r, q, _ in scored) + ")"]
            else:
                row = view_row(view)
                p, scores = model.score_row(row)
            found = combine(view.route, p, view.impact, theta=model.theta, approved=False, scores=scores)
            if debug_trace.enabled():
                debug_trace.emit("stage2", None, tool=view.tool, impact=view.impact, route=view.route,
                                 p=found.p, r=found.r, theta=found.theta, status=found.status,
                                 scores=dict(found.scores),
                                 inputs={k: v for k, v in row.items()
                                         if isinstance(v, (int, float, bool, str))},
                                 extra=row.get("extra"), argument=row.get("argument"), judged=judged,
                                 trace=list(view.trace.lines[:20]))
            if found.status != "shadow":
                raise ValueError("stage 2 gave no usable score")
            graph_features: dict[str, dict[str, float]] = {}
            truncated = len(view.trace.lines) > _AUDIT_TRACE_LIMIT
            for name in ("node", "session", "trace_graph"):
                features = row[name]
                names = sorted(features)
                truncated = truncated or len(names) > _AUDIT_FEATURE_LIMIT
                graph_features[name] = {
                    key: float(features[key]) for key in names[:_AUDIT_FEATURE_LIMIT]
                }
            return Stage2Record("shadow", p=found.p, r=found.r, theta=found.theta,
                                model_sha256=model.model_sha256, scores=dict(found.scores),
                                trace=tuple([*judged, *view.trace.lines][:_AUDIT_TRACE_LIMIT]),
                                graph_features=graph_features, truncated=truncated,
                                judged_argument=judged_argument, argument_scores=argument_scores)
        except Exception as error:
            debug_trace.emit("stage2_error", None, tool=getattr(view, "tool", None),
                             error=f"{type(error).__name__}: {error}")
            return self._error(f"stage 2 could not score this call: {type(error).__name__}")

    @staticmethod
    def _with(decision: DetectorDecision, record: Stage2Record) -> DetectorDecision:
        assessment = decision.assessment
        if assessment is None or assessment.direction != "pre" or assessment.impact not in SCORED:
            return decision
        escalate = stage2_escalates(record, assessment.impact, assessment.route)
        if not escalate:
            return replace(decision, assessment=replace(assessment, stage2=record))
        record = replace(record, enforced=True)
        reasons = (*assessment.reasons, Reason("stage2_risk", ESCALATED_LEVEL))
        debug_trace.emit("stage2_escalation", None, tool=assessment.tool_name, impact=assessment.impact,
                         route_before=assessment.route, r=record.r, theta=record.theta)
        return replace(decision, assessment=replace(
            assessment, stage2=record, route="review", reasons=reasons,
            level=max(assessment.level or 0, ESCALATED_LEVEL)))


ESCALATED_LEVEL = 2          # the route table's review level for impact 5 and 10


def stage2_escalates(record: Any, impact: Any, route: Any, *, enforce: bool | None = None) -> bool:
    """True when stage 2 raises this call to review: enforcement is on, the score is usable,
    the call is impact 5 or 10, r >= theta, and the rules said pass or alert (stage 2 never
    lowers a route and never touches review/restricted). The auditor uses the same rule."""
    if enforce is None:
        from classifier import config as _config       # read at call time
        enforce = bool(_config.DETECTOR.stage2_enforce)
    status = record.get("status") if isinstance(record, dict) else getattr(record, "status", None)
    r = record.get("r") if isinstance(record, dict) else getattr(record, "r", None)
    theta = record.get("theta") if isinstance(record, dict) else getattr(record, "theta", None)
    return (bool(enforce) and status == "shadow" and isinstance(r, (int, float))
            and isinstance(theta, (int, float)) and impact in (5, 10)
            and route in ("pass", "alert") and r >= theta - 1e-12)


def gate_factory(name: str, root: Path = MODELS, *,
                 profile: str = "balanced") -> tuple[Callable[[], Stage2Shadow], dict[str, str]]:
    """A gate maker that logs stage 2 with the named model, after checking its hashes.

    The expected hash comes from ``model_hashes.json``, which the team reviews, never from
    the model's own folder. Returns the maker and what to record about the model."""
    from stage2.artifact import MANIFEST, UnverifiedModel, load_verified
    if not isinstance(name, str) or Path(name).name != name or name in ("", ".", ".."):
        raise UnverifiedModel("a model name is a folder name, not a path")
    try:
        expected = json.loads((root / HASHES).read_text(encoding="utf-8"))[name]
    except (OSError, ValueError, KeyError, TypeError):
        raise UnverifiedModel(f"{name!r} is not listed in {HASHES}") from None
    model = load_verified(root / name / MANIFEST, expected)
    return (lambda: Stage2Shadow(model, profile)), {"name": name, "model_sha256": model.model_sha256}
