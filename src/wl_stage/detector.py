"""The WL stage at runtime: a detector that wraps the gate and scores every call's arguments.

Pipeline: clone -> parser/tagging -> lineage -> gate -> **WL stage** -> (Stage 2, optional).
It runs with or without Stage 2. Stage 2 wraps this detector and asks it for WL scores
(``score_graph``), so Stage 2 holds no WL model of its own.

Reads:  the gate's decision for a "pre" call and the run's event store (``gate.chains``).
Scores calls (each argument) and responses (each value field), recording only.
Must never: change a route or the gate's reasons (it only records), read raw values into
            its block, or raise on a failure (the block says ``error``).

Block (assessment key ``wl``): version, status (``scored`` | ``skipped`` | ``unavailable`` |
``error``), model identity, ``p_call`` (max over arguments), per-argument ``p``, ``novelty``,
node count and ``truncated``, latency. Refs only: no value, no field path of a source.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from time import perf_counter
from typing import Any

from classifier.wl_svm import GraphSnapshot
from clone.core import DetectorContext, DetectorDecision
from pipeline.gate_chain import lookup_arguments
from pipeline.gate_detector import GateAssessment

from .artifact import DEFAULT_REGISTRY, DEFAULT_ROOT, LoadedWL, WLArtifactError, load
from .labels import LABEL_VERSION
from .scorer import DEFAULT, WLConfig, WLScore, subgraph
from .walk import walk_backward

BLOCK_VERSION = f"wl-stage-1/{LABEL_VERSION}"
DEFAULT_MODEL = "wl-svm"


@dataclass(frozen=True)
class WLAssessment(GateAssessment):
    """The gate's assessment plus the WL block (written under ``wl`` by ``to_dict``)."""

    wl_block: Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        body = super().to_dict()
        if self.wl_block is not None:
            body["wl"] = dict(self.wl_block)
        return body


class WLDetector:
    """``__call__(payload, context) -> DetectorDecision``, like the gate it wraps."""

    requires_assessment = True

    def __init__(self, gate: Any, model: LoadedWL | None, *,
                 load_error: WLArtifactError | None = None) -> None:
        self.gate = gate
        self.model = model
        self.load_error = load_error
        self.config: WLConfig = model.config if model is not None else DEFAULT
        self.last_latency_ms: float | None = None
        self.__name__ = "wl_detector"
        self.__version__ = BLOCK_VERSION

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") or name == "gate":
            raise AttributeError(name)
        return getattr(self.gate, name)

    def end_run(self, run_id: str) -> Any:
        return self.gate.end_run(run_id)

    # ------------------------------------------------------------- used by Stage 2
    @property
    def identity(self) -> dict[str, str] | None:
        if self.model is None:
            return None
        return {"name": self.model.name, "model_sha256": self.model.model_sha256}

    def score_graph(self, graph: GraphSnapshot | None) -> WLScore:
        """Score one backward subgraph. Raises when no model is loaded (callers fail closed)."""
        if self.model is None:
            raise WLArtifactError("no WL model loaded",
                                  self.load_error.code if self.load_error else "wl_unavailable")
        return self.model.scorer.score(graph)

    # ------------------------------------------------------------------- call
    def __call__(self, payload: Any, context: DetectorContext | None = None) -> DetectorDecision:
        decision = self.gate(payload, context)
        if context is None or context.direction not in ("pre", "post"):
            return decision
        assessment = decision.assessment
        if assessment is None or assessment.direction != context.direction:
            return decision
        started = perf_counter()
        try:
            block = self._score(context)
        except Exception as exc:                    # noqa: BLE001 - recording only, never raise
            block = self._block("error", error=type(exc).__name__)
        block["latency_ms"] = (perf_counter() - started) * 1000.0
        self.last_latency_ms = block["latency_ms"]
        base = {f.name: getattr(assessment, f.name) for f in fields(GateAssessment)}
        return replace(decision, assessment=WLAssessment(**base, wl_block=block))

    def _block(self, status: str, **extra: Any) -> dict[str, Any]:
        model = self.model
        return {"version": BLOCK_VERSION, "status": status,
                "model": model.name if model else None,
                "model_sha256": model.model_sha256 if model else None,
                "p_call": None, "arguments": [], **extra}

    def _score(self, context: DetectorContext) -> dict[str, Any]:
        if self.model is None:
            code = self.load_error.code if self.load_error else "wl_unavailable"
            return self._block("unavailable", reason=code)
        events, _ = self.gate.chains.snapshot(context.run_id)
        call_event = next((e for e in reversed(events) if e.direction == context.direction
                           and e.interception_id is not None
                           and e.interception_id == context.interception_id), None)
        if call_event is None:
            return self._block("error", error="call_not_in_event_store")
        arguments = []
        for tag in sorted(scored_fields(call_event), key=lambda t: t.path):
            walk = walk_backward(events, call_event, tag.path,
                                 max_hops=self.config.max_hops, max_nodes=self.config.max_nodes)
            score = self.model.scorer.score(subgraph(walk))
            arguments.append({"path": tag.path, "p": score.p, "novelty": score.novelty,
                              "nodes": len(walk.nodes), "truncated": walk.truncated})
        if not arguments:
            return self._block("skipped")
        return self._block("scored", p_call=max(a["p"] for a in arguments), arguments=arguments)


def scored_fields(event: Any) -> list[Any]:
    """What the WL stage scores: a call's arguments, or a response's value fields: no
    containers, no nulls, and no text parts (``path.@...``). A part's flags already show on
    its field (``leaf_forged``); scoring each token separately gave every token of an
    attacked field the field's label, which is noise (dev AUROC 0.59 against 0.77)."""
    if event.direction == "pre":
        return lookup_arguments(event)
    return [t for t in event.tags if t.value_type not in ("null", "object", "array")
            and ".@" not in t.path]


def build_wl_detector(gate: Any, name: str | None = DEFAULT_MODEL, *,
                      root: Any = None, registry: Any = None) -> WLDetector:
    """Wrap ``gate``. With no name, or no registered/verifiable model, the detector still runs
    and records ``unavailable``; the gate's route is never affected either way."""
    if name is None:
        return WLDetector(gate, None)
    try:
        return WLDetector(gate, load(name, root or DEFAULT_ROOT, registry or DEFAULT_REGISTRY))
    except WLArtifactError as error:
        return WLDetector(gate, None, load_error=error)
