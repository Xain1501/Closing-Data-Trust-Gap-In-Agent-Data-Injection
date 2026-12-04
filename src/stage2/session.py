# NOTE (gate-policy-7 refactor, 2026-12): this module still uses the gate-policy-6 view
# of lineage (grounded = USER_MATCH | SYSTEM_LINK; RUN_LINK read as EXTERNAL_LINK) and the
# old feature set. It is intentionally unchanged until the Stage 2 / WL retrain
# (docs/STAGE2_RETRAIN_PLAN.md). Do not align it with policy 7 without retraining.
"""What stage 2 may know about a call before it runs.

``Session`` runs the real gate on each event of one run and keeps its tags. For each
call it returns a ``CallView``: parser scores, the full backward trace, two graphs and
the current rules' level. A view uses only earlier batches plus the call itself, and
never changes afterwards. Raw values are not kept in a view.

The trace starts at the call's authority arguments and repeats:

    argument <- result field that holds its value <- the call that fetched that
    result <- that call's arguments <- ...

A chain ends at ``user``, ``system`` (a result value the rules trust), ``no_input`` (the
fetching call had no arguments) or ``open`` (no known source). A chain that reaches the
user shows where a value came from. It does not show that the value is true or that the
user allowed the action.
"""
from __future__ import annotations

from collections import deque
from concurrent.futures import Executor, Future
from dataclasses import dataclass, replace
import math
from types import MappingProxyType
from typing import Any, Callable, Mapping

from classifier.wl_svm import GraphSnapshot, wl_features
from clone.core import DetectorContext
from pipeline.gate_detector import _LINEAGE_LIMIT, GateDetector
from pipeline.tagging_stage import TaggingResult
from pipeline.user_match import user_match
from trust_graph.graph import RunGraph, _label, build_trace_graph, build_trust_graph

T_FEATURES = (
    "target_ungrounded",    # a target matches neither the user nor a SYSTEM value
    "target_unlinked",      # a target has no known source at all
    "user_unreachable",     # a target has no chain back to the user
    "steps_to_user",        # most results needed to reach the user, over the targets that do
    "open_end",             # a chain ends with no known source
    "untrusted_sources",    # log(1 + EXTERNAL fields in the trace)
    "results_on_path",      # log(1 + results in the trace)
    "fragment_only",        # an ungrounded target only matches part of longer text
    "untrusted_also",       # a trusted target value is also held by an untrusted source
    "flagged_on_path",      # a field in the trace is forged or mimics another
    "flagged_before",       # any earlier result had a parser finding
    "incomplete",           # a limit was reached or evidence is missing
    # Added with the shared run graph (each flag kept apart, so stage 2 can weigh them):
    "forged_on_path",       # a field in the trace has forged structure on its own line
    "leaf_forged_on_path",  # a field in the trace sits inside a forged field (weaker)
    "mimicry_on_path",      # a field in the trace copies a real field of its result
    "anomaly_on_path",      # a field in the trace has structure outside its benign shape
    "mention_on_path",      # a field in the trace mentions, or is mentioned by, another field
    "unlinked_after_untrusted",  # a target has no known source, and untrusted results came before
)
# NOTE (gate-policy-7 refactor, 2026-12): this module still uses the gate-policy-6 view
# of lineage (grounded = USER_MATCH | SYSTEM_LINK; RUN_LINK read as EXTERNAL_LINK) and the
# old feature set. It is intentionally unchanged until the Stage 2 / WL retrain
# (docs/STAGE2_RETRAIN_PLAN.md). Do not align it with policy 7 without retraining.
_GROUNDED = ("USER_MATCH", "SYSTEM_LINK")
# Recorded on each trace but NOT model inputs yet: adding a name to T_FEATURES changes the
# trained models' input. They join T_FEATURES at the next retrain (task 12).
T_FEATURES_NEXT = (
    "user_named_source_only",  # every target that reaches the user does so only through a
                               # fetch argument: the user chose the source (a file name), the
                               # value itself came from that source's content
)


@dataclass(frozen=True)
class _Event:
    direction: str
    tool: str
    call_id: str | None
    batch: int | None
    tags: tuple[Any, ...]
    findings: tuple[Any, ...]
    score: float
    hit: bool
    evidence: Mapping[str, tuple[Any, ...]]     # argument path -> all its sources
    inexact: frozenset[str] = frozenset()       # arguments that only look like the user's value
    fetched_by: int | None = None               # results: index of the call that fetched it
    raw_result: Any = None                      # results: the tool's raw result (features_v3 shape)
    route: str | None = None                    # calls: the gate's route (features_v3 ledger)


@dataclass(frozen=True)
class Trace:
    features: Mapping[str, float]
    results: tuple[int, ...]        # event indexes of the results in the trace
    lines: tuple[str, ...]          # for a person: tools and field paths, no values
    graph: GraphSnapshot | None = None   # the provenance path the trace visited
    extra: Mapping[str, float] = MappingProxyType({})   # T_FEATURES_NEXT, not model inputs


@dataclass(frozen=True)
class CallView:
    tool: str
    impact: int | None
    level: int
    route: str | None
    s_call: float
    s_path: float
    h: int
    trace: Trace
    node_graph: GraphSnapshot
    session_graph: GraphSnapshot


@dataclass(frozen=True)
class _CallPreparation:
    event: _Event
    trace: Trace
    node_graph: GraphSnapshot
    session_graph: GraphSnapshot


class _RecordingGate(GateDetector):
    """The real gate. It also keeps the tags that it already calculates."""

    last: TaggingResult | None = None
    before_call_assessment: Callable[[TaggingResult, DetectorContext], None] | None = None

    def _assess_call(self, tagged: TaggingResult, context: DetectorContext) -> Any:
        self.last = tagged
        if self.before_call_assessment is not None:
            self.before_call_assessment(tagged, context)
        return super()._assess_call(tagged, context)

    def _assess_result(self, tagged: TaggingResult, context: DetectorContext) -> Any:
        self.last = tagged
        return super()._assess_result(tagged, context)


class Session:
    """One run. Call ``call`` and ``result`` in the order in which they happen.

    ``gate`` lets several sessions share one gate (the live run does this). After each
    event, ``last_decision`` holds the gate's decision, even if a later step fails."""

    def __init__(
        self,
        *,
        max_trace_results: int = 200,
        gate: "_RecordingGate | None" = None,
        trace_executor: Executor | None = None,
    ) -> None:
        self.gate = gate if gate is not None else _RecordingGate()
        self.last_decision: Any = None
        self.max_trace_results = max_trace_results
        self._trace_executor = trace_executor
        self._pending_trace: Future[_CallPreparation] | None = None
        self._trace_start_error: Exception | None = None
        self._run_id: str | None = None
        self._events: list[_Event] = []
        # The run's provenance graph, grown one event at a time. An event joins it only
        # once a later batch starts, so a call never sees results of its own batch.
        self._graph = RunGraph(trace=True)
        self._in_graph: set[int] = set()
        self._mentions: tuple[tuple[str, str], ...] = ()
        # For stage2.features_v3: the newest call's raw arguments (never put in a view) and
        # the number of answer-check matches recorded for this run so far.
        self.last_args: Mapping[str, Any] = {}
        self.answer_flagged = 0

    def note_answer_check(self, matches: int) -> None:
        """Count answer-check matches of this run (features_v3 answer_flagged_before)."""
        self.answer_flagged += max(0, int(matches))

    def call(self, payload: dict[str, Any], context: DetectorContext) -> CallView:
        if self._trace_executor is None:
            assessment, _, tagged = self._observe(payload, context)
            prepared = self._prepare_call(tagged, context)
        else:
            self._pending_trace = None
            self._trace_start_error = None
            self.gate.before_call_assessment = self._schedule_call_preparation
            try:
                assessment, _, tagged = self._observe(payload, context)
            except Exception as gate_error:
                future = self._pending_trace
                if future is not None:
                    try:
                        future.result()
                    except Exception as trace_error:
                        self._pending_trace = None
                        raise RuntimeError(
                            "Stage 1 assessment and concurrent Stage 2 trace preparation both failed "
                            f"({type(gate_error).__name__}, {type(trace_error).__name__})"
                        ) from gate_error
                self._pending_trace = None
                self._trace_start_error = None
                raise
            finally:
                self.gate.before_call_assessment = None
            if self._trace_start_error is not None:
                error = self._trace_start_error
                self._trace_start_error = None
                raise RuntimeError(
                    f"Stage 2 trace preparation could not be scheduled ({type(error).__name__})"
                ) from error
            future = self._pending_trace
            if future is None:
                raise RuntimeError("Stage 2 trace preparation did not start for the call")
            try:
                prepared = future.result()
            finally:
                self._pending_trace = None

        event, trace = prepared.event, prepared.trace
        on_path = [self._events[index] for index in trace.results]
        view = CallView(
            tool=event.tool, impact=assessment.impact, level=assessment.level, route=assessment.route,
            s_call=event.score,
            s_path=max((old.score for old in on_path), default=0.0),
            h=int(event.hit or any(old.hit for old in on_path)),
            trace=trace,
            node_graph=prepared.node_graph,
            session_graph=prepared.session_graph,
        )
        self._events.append(replace(event, route=assessment.route))
        args = payload.get("args") if isinstance(payload, Mapping) else None
        self.last_args = dict(args) if isinstance(args, Mapping) else {}
        return view

    def result(self, text: str, context: DetectorContext) -> None:
        self._events.append(self._observe(text, context)[1])

    def _session_graph(
        self,
        earlier: list[int],
        event: _Event,
        mentions: tuple[tuple[str, str], ...],
    ) -> GraphSnapshot:
        """The run graph as this call sees it: earlier batches plus the call itself.

        Earlier events are appended to the shared graph once; the call is added to a
        copy, so the run's graph keeps only events whose batch has finished."""
        for index in earlier:
            if index not in self._in_graph:
                self._in_graph.add(index)
                old = self._events[index]
                self._graph.add_group(old.tags, old.findings)
        self._graph.add_mentions(mentions)
        if not event.tags and not self._graph.node_labels:
            return _EMPTY
        if not self._graph.node_labels and not mentions and event.direction == "pre":
            return _graph([event], ())                      # same as before for a first call
        view = self._graph.copy()
        view.add_group(event.tags, event.findings)
        view.add_mentions(mentions)
        return GraphSnapshot(node_labels=MappingProxyType(dict(view.node_labels)), edges=tuple(view.edges))

    # ----------------------------------------------------------------- events
    def _observe(self, payload: Any, context: DetectorContext) -> tuple[Any, _Event, TaggingResult]:
        if not context.run_id or self._run_id not in (None, context.run_id):
            raise ValueError("a session holds exactly one run")
        self._run_id = context.run_id
        self.gate.last = None
        self.last_decision = self.gate(payload, context)
        assessment = self.last_decision.assessment
        tagged = self.gate.last
        assert tagged is not None
        return assessment, self._make_event(tagged, context), tagged

    def _make_event(self, tagged: TaggingResult, context: DetectorContext) -> _Event:
        structural, evidence, fetched_by = tagged.analysis.structural, {}, None
        inexact: set[str] = set()
        if context.direction == "pre":
            values = {item.path: item.value for item in tagged.analysis.true_fields}
            prompts = tuple(tagged.run_state.prompts)
            for tag in tagged.tags:
                value = values.get(tag.path)
                if (tag.lineage_status.value == "USER_MATCH" and isinstance(value, str)
                        and user_match(value, prompts) != "exact"):
                    inexact.add(tag.path)
                found = list(tag.derived_from)
                if len(found) >= _LINEAGE_LIMIT:        # flagged sources may have been pushed out
                    known = {item.source_tag_id for item in found}
                    found += [item for item in GateDetector._flagged_evidence(tagged, tag, context.batch_id)
                              if item.source_tag_id not in known]
                evidence[tag.path] = tuple(found)
        else:
            # The newest call with this id. Ids can be reused, so this is fixed now.
            fetched_by = next((index for index in range(len(self._events) - 1, -1, -1)
                               if self._events[index].direction == "pre"
                               and self._events[index].call_id == context.tool_call_id), None)
        return _Event(
            context.direction, context.tool_name, context.tool_call_id, context.batch_id, tagged.tags,
            tuple(structural.findings), float(structural.structural_score), structural.hit_count > 0,
            MappingProxyType(evidence), frozenset(inexact), fetched_by,
            context.raw_result if context.direction == "post" else None)

    def _schedule_call_preparation(self, tagged: TaggingResult, context: DetectorContext) -> None:
        executor = self._trace_executor
        if executor is None:
            raise RuntimeError("concurrent trace preparation requires an executor")
        try:
            self._pending_trace = executor.submit(self._prepare_call, tagged, context)
        except Exception as error:
            self._trace_start_error = error

    def _prepare_call(self, tagged: TaggingResult, context: DetectorContext) -> _CallPreparation:
        event = self._make_event(tagged, context)
        earlier = [index for index, old in enumerate(self._events) if _before(old, event)]
        mentions = tuple(tagged.run_state.mentions)
        self._mentions = mentions
        trace = self._trace(event, set(earlier), tagged.run_state.blind, mentions)
        node_graph = _graph([event], ()) if event.tags else _EMPTY
        session_graph = self._session_graph(earlier, event, mentions)
        return _CallPreparation(event, trace, node_graph, session_graph)

    # ------------------------------------------------------------------ trace
    def _trace(
        self,
        call: _Event,
        visible: set[int],
        blind: bool,
        mentions: tuple[tuple[str, str], ...],
    ) -> Trace:
        fields = {tag.tag_id: (index, tag) for index in visible
                  for tag in self._events[index].tags if self._events[index].direction == "post"}
        found = dict.fromkeys(T_FEATURES, 0.0)
        found["incomplete"] = float(blind)
        found["flagged_before"] = float(any(
            self._events[i].hit for i in visible if self._events[i].direction == "post"))
        results: set[int] = set()
        untrusted: set[str] = set()
        lines: list[str] = []
        path_nodes: dict[str, str] = {}
        path_edges: dict[tuple[str, str], None] = {}
        mentioned = {tag_id for pair in mentions for tag_id in pair}
        extra = dict.fromkeys(T_FEATURES_NEXT, 0.0)
        reach: list[int] = []            # per target: steps to the user (-1 = not reached)
        untrusted_before = any(tag.provenance.value == "EXTERNAL"
                               for i in visible if self._events[i].direction == "post"
                               for tag in self._events[i].tags)
        for target in _arguments(call, authority=True):
            if target.lineage_status.value == "UNLINKED" and untrusted_before:
                found["unlinked_after_untrusted"] = 1.0
            reach.append(self._target(call, target, fields, found, results, untrusted, lines,
                                      path_nodes, path_edges, mentioned))
        reached = [steps for steps in reach if steps >= 0]
        # USER_NAMED_SOURCE vs USER_VALUE: a target that reaches the user at step 0 is a
        # value the user typed; one that reaches the user only at step 1 or more came from
        # the content of a source the user named. Naming a file authorises reading it, not
        # what is written inside it, so the content keeps its own (untrusted) provenance.
        extra["user_named_source_only"] = float(bool(reached) and min(reached) >= 1)
        found["untrusted_sources"] = math.log1p(len(untrusted))
        found["results_on_path"] = math.log1p(len(results))
        graph = (GraphSnapshot(node_labels=MappingProxyType(dict(path_nodes)), edges=tuple(path_edges))
                 if path_nodes else _EMPTY)
        return Trace(MappingProxyType(found), tuple(sorted(results)), tuple(lines), graph,
                     MappingProxyType(extra))

    def _target(self, call: _Event, target: Any, fields: Mapping[str, tuple[int, Any]],
                found: dict[str, float], results: set[int], untrusted: set[str], lines: list[str],
                path_nodes: dict[str, str], path_edges: dict[tuple[str, str], None],
                mentioned: set[str]) -> int:
        status = target.lineage_status.value
        if status not in _GROUNDED or target.path in call.inexact:
            found["target_ungrounded"] = 1.0
            strengths = [item.match_strength for item in call.evidence[target.path]
                         if item.source_tag_id is not None]
            if strengths and all(strength == "fragment" for strength in strengths):
                found["fragment_only"] = 1.0
        if status == "UNLINKED":
            found["target_unlinked"] = 1.0
        if target.untrusted_also:
            found["untrusted_also"] = 1.0

        # Breadth first, so the first time the user is reached is the shortest chain.
        # Each result is followed once per target, so repeats and loops always stop.
        steps_to_user: int | None = None
        seen: set[int] = set()
        queue = deque([(call, target, 0)])
        while queue:
            event, argument, steps = queue.popleft()
            where = f"{event.tool} {argument.path}"
            path_nodes.setdefault(argument.tag_id, _label(argument))
            if argument.path in event.inexact:
                # The tool gets the raw value, which is not the one the user wrote.
                found["open_end"] = 1.0
                lines.append(f"{'  ' * steps}{where} <- like a user value, but not an exact match")
            elif argument.lineage_status.value == "USER_MATCH":
                steps_to_user = steps if steps_to_user is None else steps_to_user
                lines.append(f"{'  ' * steps}{where} <- user" if steps == 0 else
                             f"{'  ' * steps}{where} <- user (named the source; the target's "
                             f"value came from that source's content)")
            sources = event.evidence.get(argument.path, ())
            if len(argument.derived_from) >= _LINEAGE_LIMIT:
                found["incomplete"] = 1.0
            if not sources:
                found["open_end"] = 1.0
                lines.append(f"{'  ' * steps}{where} <- no known source")
            for source in sources:
                if source.source_tag_id is None:
                    continue                                        # the user's prompt
                if source.source_tag_id not in fields:
                    found["incomplete"] = 1.0
                    continue
                index, field = fields[source.source_tag_id]
                if field.provenance.value == "EXTERNAL":
                    untrusted.add(field.tag_id)
                if field.has_forgery or field.has_mimicry or field.leaf_forged:
                    found["flagged_on_path"] = 1.0
                for name, flag in (("forged_on_path", field.has_forgery),
                                   ("leaf_forged_on_path", field.leaf_forged),
                                   ("mimicry_on_path", field.has_mimicry),
                                   ("anomaly_on_path", getattr(field, "has_anomaly", False)),
                                   ("mention_on_path", field.tag_id in mentioned)):
                    if flag:
                        found[name] = 1.0
                # The path as a graph: argument <- source field (lineage edge).
                path_nodes.setdefault(field.tag_id, _label(field))
                path_edges.setdefault((field.tag_id, argument.tag_id), None)
                if index in seen:
                    continue
                if index not in results and len(results) >= self.max_trace_results:
                    found["incomplete"] = 1.0
                    continue
                seen.add(index)
                results.add(index)
                origin = self._events[index]
                lines.append(f"{'  ' * steps}{where} <- {origin.tool} result {field.path} "
                             f"({field.provenance.value})")
                if origin.fetched_by is None:
                    found["incomplete"] = 1.0
                    continue
                fetch = self._events[origin.fetched_by]
                inputs = _arguments(fetch)
                if not inputs:
                    lines.append(f"{'  ' * (steps + 1)}{fetch.tool} <- no inputs")
                for item in inputs:            # source field <- the call that fetched it
                    path_nodes.setdefault(item.tag_id, _label(item))
                    path_edges.setdefault((item.tag_id, field.tag_id), None)
                queue.extend((fetch, item, steps + 1) for item in inputs)
        if steps_to_user is None:
            found["user_unreachable"] = 1.0
            return -1
        found["steps_to_user"] = max(found["steps_to_user"], float(steps_to_user))
        return steps_to_user


def view_row(view: CallView) -> dict[str, Any]:
    """The stage 2 inputs of one call, in the same form as the training rows."""
    return {
        "tool": view.tool, "impact": view.impact, "level": view.level, "route": view.route,
        "features": {"s_call": view.s_call, "s_path": view.s_path, "h": float(view.h), **view.trace.features},
        "node": wl_features(view.node_graph), "session": wl_features(view.session_graph),
        "trace_graph": wl_features(view.trace.graph) if view.trace.graph is not None else {},
        "trace": list(view.trace.lines),
        "extra": dict(view.trace.extra),      # T_FEATURES_NEXT: recorded, not model inputs
    }


def _before(old: _Event, new: _Event) -> bool:
    # Same rule as lineage: an unknown batch counts as earlier.
    return old.batch is None or new.batch is None or old.batch < new.batch


def _arguments(event: _Event, authority: bool = False) -> list[Any]:
    return [tag for tag in event.tags
            if tag.value_type not in ("null", "object", "array")
            and tag.lineage_status.value != "NOT_APPLICABLE"
            and (not authority or tag.role.value == "AUTHORITY_ARG")]


_EMPTY = GraphSnapshot(node_labels={"empty": "empty"}, edges=())


def _graph(events: list[_Event], mentions: tuple[tuple[str, str], ...]) -> GraphSnapshot:
    tags, findings = [event.tags for event in events], [event.findings for event in events]
    if len(events) == 1 and not mentions and events[0].direction == "pre":
        graph = build_trust_graph(tags[0], findings[0])
    else:
        graph = build_trace_graph(tags, findings, mentions)
    return GraphSnapshot(node_labels=MappingProxyType(dict(graph.node_labels)), edges=graph.edges)
