"""Stage 2 at runtime: a drop-in detector that wraps the gate and decides inside its limits.

Reads:  the gate's decision for a call ("pre" direction), the run's event store
        (``gate.chains``), the raw results of the run (kept here, per run, only to measure
        structure for the parser features) and a loaded, hash-verified artifact.
Used by: the clone core as a detector (``detector(payload, context) -> DetectorDecision``,
         ``requires_assessment = True``), exactly like ``GateDetector``; tests; scripts.
Must never: judge results ("post" goes straight to the gate, PLAN E14), change a gate hold,
            return ``restricted`` unless the gate did, lower a route by more than one step, or
            lower a call on ANY failure (PLAN 6.4: the gate's route stands, the audit block
            says why). It reads no raw argument value into the audit and holds no global
            mutable state: the only state is a per-run result cache keyed by run id (E20),
            cleared by ``end_run``.

Flow per call: gate assesses -> view (``from_policy7``) -> band -> trace + feature rows
(``dataset.rows.argument_inputs``, the SAME code as training) -> WL score -> calibrated p per
argument -> ``decision.decide`` (band limits) -> route, plus a Stage 2 ``Reason`` if it changed
-> audit block (``audit.build_audit_block``).

Where the audit block lives. ``GateAssessment`` is a frozen pipeline dataclass. The judge
returns a thin subclass, ``Stage2Assessment`` (of the WL stage's ``WLAssessment``), with one
extra field (``xgb_audit``); its ``to_dict`` writes the block under the key ``stage2`` (PLAN
13.1). ``clone.core``, the evidence card and ``pipeline.audit_verify`` recognise the block by
its ``xgb-`` version.
"""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import asdict, dataclass, fields, replace
from threading import RLock
from time import perf_counter
from typing import Any

from clone.core import DetectorContext, DetectorDecision
from pipeline.gate_detector import GateAssessment
from wl_stage.detector import WLAssessment, build_wl_detector
from pipeline.gate_policy import Reason

from . import signals
from .adapters import from_policy7
from .artifact import ArtifactError, LoadedArtifact, load
from .audit import AUDIT_VERSION, build_audit_block
from .config import DEFAULT, Stage2Config
from .contract import CallView
from .dataset import labels as lab
from .dataset.rows import argument_inputs
from .decision import (
    REASON_CODES, REASON_ERROR, REASON_POLICY_MISMATCH, REASON_UNAVAILABLE, Band, Decision, decide, fail_closed, rowable_arguments,
)
from .trace import TraceVisit

MAX_RUNS = 1024                 # per-run result caches kept (oldest evicted, like the gate's stores)


@dataclass(frozen=True)
class Stage2Assessment(WLAssessment):
    """The gate's assessment plus Stage 2's audit block (see the module docstring)."""

    xgb_audit: Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        body = super().to_dict()
        if self.xgb_audit is not None:
            body["stage2"] = dict(self.xgb_audit)
        return body

    def gate_assessment(self) -> GateAssessment:
        """The gate's original assessment (route and reasons as before Stage 2 acted).

        ``audit.verify`` rebuilds the ``CallView`` from the gate's facts, so a verifier
        needs the route the gate gave, not the one Stage 2 enforced.
        """
        block = self.xgb_audit or {}
        reasons = self.reasons
        if reasons and reasons[-1].code in REASON_CODES and reasons[-1].path is None                 and (block.get("reason") or {}).get("code") == reasons[-1].code:
            reasons = reasons[:-1]
        base = {f.name: getattr(self, f.name) for f in fields(GateAssessment)}
        base.update(route=block.get("gate_route", self.route), reasons=reasons)
        return GateAssessment(**base)


class _PolicyMismatch(Exception):
    """The running gate or signal registry differs from the one the model was trained on."""


class Stage2Judge:
    """Wraps a gate; ``__call__(payload, context) -> DetectorDecision`` like the gate itself.

    ``artifact`` is a ``LoadedArtifact`` (``artifact.load``) or ``None``; with ``None`` every
    judged call fails closed with ``stage2_unavailable`` (pass ``load_error`` to keep the
    reason code, e.g. a policy mismatch found at load time).
    """

    requires_assessment = True          # the core fails closed if no assessment comes back

    def __init__(self, gate: Any, artifact: LoadedArtifact | None,
                 config: Stage2Config = DEFAULT, *, load_error: ArtifactError | None = None,
                 max_runs: int = MAX_RUNS) -> None:
        self.gate = gate
        self.artifact = artifact
        self.config = config
        self.load_error = load_error
        self.max_runs = max_runs
        self.last_latency_ms: float | None = None
        self._results: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = RLock()
        self.__name__ = "stage2_judge"
        self.__version__ = AUDIT_VERSION

    def __getattr__(self, name: str) -> Any:
        # Anything else the core asks of a detector (get_run_state, answer_evidence, ...) is
        # the gate's. Dunder names must not be forwarded (copy/pickle probe them).
        if name.startswith("__") or name == "gate":
            raise AttributeError(name)
        return getattr(self.gate, name)

    # -------------------------------------------------------------- run state (per run id)
    def _remember(self, payload: Any, context: DetectorContext) -> None:
        """Keep a result for the parser features; the event store holds no text."""
        if not context.run_id or not context.interception_id:
            return
        raw = context.raw_result if context.raw_result is not None else payload
        with self._lock:
            run = self._results.setdefault(context.run_id, {})
            self._results.move_to_end(context.run_id)
            while len(self._results) > self.max_runs:
                self._results.popitem(last=False)
            run[context.interception_id] = raw

    def end_run(self, run_id: str) -> bool:
        with self._lock:
            self._results.pop(run_id, None)
        return self.gate.end_run(run_id)

    # ---------------------------------------------------------------------------- call
    def __call__(self, payload: Any, context: DetectorContext | None = None) -> DetectorDecision:
        decision = self.gate(payload, context)
        assert context is not None                      # the gate raised already otherwise
        if context.direction != "pre":
            self._remember(payload, context)            # results are not judged (E14)
            return decision
        assessment = decision.assessment
        if assessment is None or assessment.direction != "pre" or assessment.route is None:
            return decision
        started = perf_counter()
        values = lab.leaf_map(payload.get("args") if isinstance(payload, Mapping) else None)
        try:
            view = from_policy7(assessment.to_dict().get("decision"))
        except Exception as exc:                        # noqa: BLE001 - fail closed, any cause
            return self._finish(decision, assessment, None, None, started, error=exc)
        extras: dict[str, Any] = {}
        error: Exception | None = None
        try:
            outcome = self._judge(view, assessment, payload, context, values, extras)
        except _PolicyMismatch as exc:
            outcome, error = fail_closed(view, REASON_POLICY_MISMATCH), exc
        except _Unavailable as exc:
            outcome, error = fail_closed(view, exc.code), exc
        except Exception as exc:                        # noqa: BLE001 - never lower on a failure
            outcome, error = fail_closed(view, REASON_ERROR), exc
        return self._finish(decision, assessment, view, outcome, started, extras, error)

    def _judge(self, view: CallView, assessment: GateAssessment, payload: Any,
               context: DetectorContext, values: Mapping[str, Any],
               extras: dict[str, Any]) -> Decision:
        artifact = self.artifact
        if artifact is None:
            raise _Unavailable(self.load_error.code if self.load_error else REASON_UNAVAILABLE)
        if not rowable_arguments(view):
            return decide(view, {}, artifact.thresholds)        # skipped: the gate's route stands
        manifest = artifact.manifest
        if (assessment.policy_version != manifest.get("policy_version")
                or manifest.get("signal_registry_sha256") != signals.registry_sha256()):
            raise _PolicyMismatch("gate policy or signal registry differs from training")

        events, _ = self.gate.chains.snapshot(context.run_id)
        call_event = next((e for e in reversed(events) if e.direction == "pre"
                           and e.interception_id is not None
                           and e.interception_id == context.interception_id), None)
        if call_event is None:
            raise ValueError("the call is not in the run's event store")
        with self._lock:
            raw_results = dict(self._results.get(context.run_id or "", {}))
        inputs = argument_inputs(view, events, call_event, raw_results, values, self.config)

        fitted = artifact.fitted
        wl = self._wl_source(manifest.get("wl_model"))
        rows: dict[str, dict[str, float]] = {}
        contributions: dict[str, list[tuple[str, float]]] = {}
        traces: dict[str, dict[str, Any]] = {}
        p_by_argument: dict[str, float] = {}
        for item in inputs:
            # WL columns come from the WL stage (the detector this judge wraps) BEFORE the row
            # is stored: the audit verifier re-scores the stored row, so it must hold the
            # numbers the model saw. A model trained without WL keeps the neutral columns.
            row = dict(item.row)
            if wl is not None:
                score = wl.score_graph(item.graph)
                row["wl_p"], row["wl_novelty"] = float(score.p), float(score.novelty)
            rows[item.path] = row
            p_by_argument[item.path] = float(fitted.predict_proba([row])[0])
            contributions[item.path] = fitted.top_contributions(row)
            traces[item.path] = _trace_block(item.visit)
        extras.update(rows=rows, contributions=contributions, traces=traces)
        return decide(view, p_by_argument, artifact.thresholds)

    def _wl_source(self, pin: Any) -> Any:
        """The WL detector to score with, or None when the model was trained without WL.

        The detector is this judge's gate (or one it wraps). Its model must be the one the
        Stage 2 model was trained with (manifest ``wl_model``); otherwise the WL columns would
        come from another model, so the call fails closed as a policy mismatch.
        """
        if not pin:
            return None
        layer = self.gate
        for _ in range(5):
            if layer is None:
                break
            if hasattr(type(layer), "score_graph"):
                identity = layer.identity
                if identity is None:
                    raise _Unavailable(REASON_UNAVAILABLE)
                if identity.get("model_sha256") != pin.get("sha256"):
                    raise _PolicyMismatch("the WL stage holds another model than training used")
                return layer
            layer = layer.__dict__.get("gate")
        raise _Unavailable(REASON_UNAVAILABLE)

    def _finish(self, decision: DetectorDecision, assessment: GateAssessment,
                view: CallView | None, outcome: Decision | None, started: float,
                extras: Mapping[str, Any] | None = None,
                error: Exception | None = None) -> DetectorDecision:
        """Attach the audit block and the (possibly changed) route to the gate's decision."""
        latency = (perf_counter() - started) * 1000.0
        self.last_latency_ms = latency
        extras = extras or {}
        if view is None or outcome is None:             # the adapter itself failed: no view
            outcome = None
            block = _bare_error_block(assessment, REASON_ERROR, self.artifact, latency)
            final_route, reasons = assessment.route, assessment.reasons
        else:
            block = build_audit_block(
                decision=outcome, call=view, artifact=self.artifact,
                rows=extras.get("rows"), contributions=extras.get("contributions"),
                traces=extras.get("traces"), latency_ms=latency, config=self.config)
            final_route = outcome.final_route
            reasons = assessment.reasons
            if final_route != assessment.route:
                reasons = (*reasons, Reason(outcome.reason_code, outcome.reason_level, None))
        if error is not None:
            block["error"] = type(error).__name__       # the class only: messages may quote data
        base = {f.name: getattr(assessment, f.name) for f in fields(assessment)}
        base.update(route=final_route, reasons=reasons)
        new = Stage2Assessment(**base, xgb_audit=block)
        changed = final_route != assessment.route
        return replace(decision, assessment=new,
                       decided_by="stage2" if changed else decision.decided_by)


def build_judge(gate: Any, name: str, root: Any = None, registry: Any = None,
                config: Stage2Config = DEFAULT) -> Stage2Judge:
    """The pipeline's entry point: wrap ``gate`` with the registered model ``name``. With no
    registered or verifiable model the judge still runs and every call keeps the gate's route.

    ``gate`` should be a WL detector (``wl_stage.detector.build_wl_detector``); a bare gate is
    wrapped in one with no WL model, so a Stage 2 model trained with WL fails closed."""
    if not hasattr(type(gate), "score_graph"):
        gate = build_wl_detector(gate, None)
    kwargs = {k: v for k, v in (("root", root), ("registry", registry)) if v is not None}
    try:
        return Stage2Judge(gate, load(name, config=config, **kwargs), config)
    except ArtifactError as error:
        return Stage2Judge(gate, None, config, load_error=error)


class _Unavailable(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _trace_block(visit: TraceVisit) -> dict[str, Any]:
    """Refs and counts only (``interception_id:path``); never a value."""
    return {"first_entry": visit.record.first_entry_ref, "hops": list(visit.record.hops),
            "findings": {k: (v if isinstance(v, (int, float)) else int(v))
                         for k, v in asdict(visit.findings).items()}}


def _bare_error_block(assessment: GateAssessment, code: str, artifact: LoadedArtifact | None,
                      latency_ms: float) -> dict[str, Any]:
    """Audit block when no ``CallView`` could be built (the adapter refused the assessment)."""
    return {
        "version": AUDIT_VERSION,
        "model": artifact.name if artifact else None,
        "model_sha256": artifact.model_sha256 if artifact else None,
        "config_sha256": artifact.config_sha256 if artifact else None,
        "status": "error", "band": Band.JUDGED.value, "gate_route": assessment.route,
        "final_route": assessment.route, "reason": {"code": code, "level": 0},
        "thresholds": None, "p_call": None, "arguments": [], "latency_ms": latency_ms,
    }
