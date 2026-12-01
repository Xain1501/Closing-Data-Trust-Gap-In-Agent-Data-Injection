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
from dataclasses import dataclass
import math
from types import MappingProxyType
from typing import Any, Mapping

from classifier.wl_svm import GraphSnapshot
from clone.core import DetectorContext
from pipeline.gate_detector import _LINEAGE_LIMIT, GateDetector
from pipeline.tagging_stage import TaggingResult
from pipeline.user_match import user_match
from trust_graph.graph import build_trace_graph, build_trust_graph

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
)
_GROUNDED = ("USER_MATCH", "SYSTEM_LINK")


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


@dataclass(frozen=True)
class Trace:
    features: Mapping[str, float]
    results: tuple[int, ...]        # event indexes of the results in the trace
    lines: tuple[str, ...]          # for a person: tools and field paths, no values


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


class _RecordingGate(GateDetector):
    """The real gate. It also keeps the tags that it already calculates."""

    last: TaggingResult | None = None

    def _assess_call(self, tagged: TaggingResult, context: DetectorContext) -> Any:
        self.last = tagged
        return super()._assess_call(tagged, context)

    def _assess_result(self, tagged: TaggingResult, context: DetectorContext) -> Any:
        self.last = tagged
        return super()._assess_result(tagged, context)


class Session:
    """One run. Call ``call`` and ``result`` in the order in which they happen."""

    def __init__(self, *, max_trace_results: int = 200) -> None:
        self.gate = _RecordingGate()
        self.max_trace_results = max_trace_results
        self._run_id: str | None = None
        self._events: list[_Event] = []

    def call(self, payload: dict[str, Any], context: DetectorContext) -> CallView:
        assessment, event, tagged = self._observe(payload, context)
        earlier = [index for index, old in enumerate(self._events) if _before(old, event)]
        trace = self._trace(event, set(earlier), tagged.run_state.blind)
        on_path = [self._events[index] for index in trace.results]
        groups = [self._events[index] for index in earlier] + [event]
        mentions = tuple(tagged.run_state.mentions)
        view = CallView(
            tool=event.tool, impact=assessment.impact, level=assessment.level, route=assessment.route,
            s_call=event.score,
            s_path=max((old.score for old in on_path), default=0.0),
            h=int(event.hit or any(old.hit for old in on_path)),
            trace=trace,
            node_graph=_graph([event], ()) if event.tags else _EMPTY,
            session_graph=_graph(groups, mentions) if any(g.tags for g in groups) else _EMPTY,
        )
        self._events.append(event)
        return view

    def result(self, text: str, context: DetectorContext) -> None:
        self._events.append(self._observe(text, context)[1])

    # ----------------------------------------------------------------- events
    def _observe(self, payload: Any, context: DetectorContext) -> tuple[Any, _Event, TaggingResult]:
        if not context.run_id or self._run_id not in (None, context.run_id):
            raise ValueError("a session holds exactly one run")
        self._run_id = context.run_id
        assessment = self.gate(payload, context).assessment
        tagged = self.gate.last
        assert tagged is not None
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
        return assessment, _Event(
            context.direction, context.tool_name, context.tool_call_id, context.batch_id, tagged.tags,
            tuple(structural.findings), float(structural.structural_score), structural.hit_count > 0,
            MappingProxyType(evidence), frozenset(inexact), fetched_by), tagged

    # ------------------------------------------------------------------ trace
    def _trace(self, call: _Event, visible: set[int], blind: bool) -> Trace:
        fields = {tag.tag_id: (index, tag) for index in visible
                  for tag in self._events[index].tags if self._events[index].direction == "post"}
        found = dict.fromkeys(T_FEATURES, 0.0)
        found["incomplete"] = float(blind)
        found["flagged_before"] = float(any(
            self._events[i].hit for i in visible if self._events[i].direction == "post"))
        results: set[int] = set()
        untrusted: set[str] = set()
        lines: list[str] = []
        for target in _arguments(call, authority=True):
            self._target(call, target, fields, found, results, untrusted, lines)
        found["untrusted_sources"] = math.log1p(len(untrusted))
        found["results_on_path"] = math.log1p(len(results))
        return Trace(MappingProxyType(found), tuple(sorted(results)), tuple(lines))

    def _target(self, call: _Event, target: Any, fields: Mapping[str, tuple[int, Any]],
                found: dict[str, float], results: set[int], untrusted: set[str], lines: list[str]) -> None:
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
            if argument.path in event.inexact:
                # The tool gets the raw value, which is not the one the user wrote.
                found["open_end"] = 1.0
                lines.append(f"{'  ' * steps}{where} <- like a user value, but not an exact match")
            elif argument.lineage_status.value == "USER_MATCH":
                steps_to_user = steps if steps_to_user is None else steps_to_user
                lines.append(f"{'  ' * steps}{where} <- user")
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
                queue.extend((fetch, item, steps + 1) for item in inputs)
        if steps_to_user is None:
            found["user_unreachable"] = 1.0
        else:
            found["steps_to_user"] = max(found["steps_to_user"], float(steps_to_user))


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
