"""Backward walk over a run's recorded events: the nodes an argument's value came through.

Reads:  the gate's event store (``pipeline.gate_chain.Event``: tags and per-argument
        sources, never raw values), the call being judged and one argument path.
Used by: ``wl_stage.graph`` (the WL subgraph) and Stage 2's tracer
         (``XGBoostStage2.trace``), which computes its findings from the same walk, so the
         WL stage, Stage 2 training and Stage 2 at runtime all see the same graph.
Must never: read raw tool text, look at tool names, mutate the events, or treat a cap hit
            as a clean walk (``truncated`` is set instead).

Walk: argument -> source result field -> the call that fetched that result -> that call's
arguments -> their sources, breadth first and in sorted order (deterministic). It is the
gate's own walk (``gate_chain.trace_argument``) that also keeps the visited nodes.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field as dc_field
from typing import Any

from pipeline.gate_chain import Event, lookup_arguments

DEFAULT_MAX_HOPS = 8
DEFAULT_MAX_NODES = 200


@dataclass(frozen=True)
class TraceNode:
    """One visited node (metadata only, no values)."""

    node_id: str                # the FieldTag's tag_id (unique per run)
    tag: Any                    # trust_graph.tagging.FieldTag
    kind: str                   # "field" (a source result field), "argument" (a call's
                                # argument) or "result" (the response field being judged)
    hop: int                    # 0 = the argument's direct source
    event_index: int            # index into the event tuple (-1 when unknown)
    in_text: bool = False       # some link reaching this field matched inside free text
    ref: str = ""               # "interception_id:path", the audit reference


@dataclass(frozen=True)
class Walk:
    nodes: tuple[TraceNode, ...]
    edges: tuple[tuple[str, str], ...]      # (source node_id, consumer node_id), sorted
    truncated: bool
    first_strong_batch: int | None          # earliest visible batch holding a strong signal
    # Response field node -> flags raised by its own text parts (rows, cells, tokens). The
    # tag itself is not changed (Stage 2's trace counts stay as they are); WL labels use it.
    part_flags: dict[str, dict[str, bool]] = dc_field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not self.nodes


def _val(x: Any) -> Any:
    return getattr(x, "value", x)


def strong_count(tag: Any) -> int:
    return (int(bool(getattr(tag, "has_forgery", False)))
            + int(bool(getattr(tag, "has_mimicry", False)))
            + int(bool(getattr(tag, "leaf_forged", False))))


def weak_count(tag: Any) -> int:
    return (int(bool(getattr(tag, "has_anomaly", False)))
            + int(bool(getattr(tag, "untrusted_also", False))))


def _before(old: Event, batch: int | None) -> bool:
    # Same rule as the gate and lineage: an unknown batch counts as earlier.
    return old.batch is None or batch is None or old.batch < batch


def _ref(event: Event, index: int, tag: Any) -> str:
    return f"{event.interception_id or f'event{index}'}:{tag.path}"


def walk_backward(
    events: Sequence[Event],
    call_event: Event,
    argument_path: str,
    evidence: Sequence[Any] | None = None,
    *,
    max_hops: int = DEFAULT_MAX_HOPS,
    max_nodes: int = DEFAULT_MAX_NODES,
) -> Walk:
    """Walk one argument back through the run. ``evidence`` defaults to
    ``call_event.evidence[argument_path]``, where the gate keeps the argument's sources."""
    events = tuple(events)
    call_index = next((i for i, e in enumerate(events) if e is call_event), -1)

    fields: dict[str, tuple[int, Any]] = {}
    first_strong_batch: int | None = None
    for index, event in enumerate(events):
        if event.direction != "post":
            continue
        visible = _before(event, call_event.batch)
        for tag in event.tags:
            if strong_count(tag) and event.batch is not None and (
                    first_strong_batch is None or event.batch < first_strong_batch):
                first_strong_batch = event.batch
            if visible:
                fields[tag.tag_id] = (index, tag)

    if evidence is None:
        evidence = call_event.evidence.get(argument_path, ())
    argument_tag = next((t for t in call_event.tags if t.path == argument_path), None)

    nodes: dict[str, TraceNode] = {}
    pending_edges: set[tuple[str, str]] = set()
    fetch_inputs: dict[int, list[str]] = {}
    expanded: set[int] = set()
    truncated = False

    def add_node(tag: Any, kind: str, hop: int, index: int, event: Event | None,
                 in_text: bool = False) -> bool:
        nonlocal truncated
        old = nodes.get(tag.tag_id)
        if old is None:
            if len(nodes) >= max_nodes:
                truncated = True
                return False
            ref = _ref(event, index, tag) if event is not None else ""
            nodes[tag.tag_id] = TraceNode(tag.tag_id, tag, kind, hop, index, in_text, ref)
        elif in_text and not old.in_text:
            nodes[tag.tag_id] = TraceNode(old.node_id, old.tag, old.kind, old.hop,
                                          old.event_index, True, old.ref)
        return True

    queue: deque[tuple[int, Any, Sequence[Any], int]] = deque(
        [(call_index, argument_tag, tuple(evidence), 0)])
    followed: set[str] = set()                  # result fields whose own sources were queued
    if call_event.direction == "post" and argument_tag is not None:
        # A response field: the field itself is always a node (its own flags are evidence),
        # fed by its own sources (above) and by the inputs of the call that fetched it.
        add_node(argument_tag, "result", 0, call_index, call_event)
        followed.add(argument_tag.tag_id)
        if call_event.fetched_by is not None:
            fetch = events[call_event.fetched_by]
            for input_tag in sorted(lookup_arguments(fetch), key=lambda t: t.path):
                input_sources = tuple(fetch.evidence.get(input_tag.path, ()))
                if any(s.source_tag_id is not None for s in input_sources):
                    pending_edges.add((input_tag.tag_id, argument_tag.tag_id))
                    queue.append((call_event.fetched_by, input_tag, input_sources, 1))
        elif call_index >= 0:
            truncated = True
    while queue:
        event_index, consumer, sources, hop = queue.popleft()
        event = events[event_index] if event_index >= 0 else call_event
        ordered = sorted((s for s in sources if s.source_tag_id is not None),
                         key=lambda s: (str(s.source_tag_id), str(_val(s.match_form)),
                                        str(_val(s.match_strength))))
        for source in ordered:
            found = fields.get(source.source_tag_id)
            if found is None:               # the source was dropped or is out of order
                truncated = True
                continue
            index, field = found
            origin = events[index]
            if not add_node(field, "field", hop, index, origin,
                            bool(getattr(source, "source_in_text", False))):
                continue
            own = tuple(origin.evidence.get(field.path, ())) if origin.evidence else ()
            if field.tag_id not in followed and any(s.source_tag_id is not None for s in own):
                # The result field's own value came from an earlier field (results are linked
                # like arguments): follow it back to where it first entered the run.
                followed.add(field.tag_id)
                if hop + 1 >= max_hops:
                    truncated = True
                else:
                    queue.append((index, field, own, hop + 1))
            if consumer is not None:
                # The consumer exists only when something fed it, so an argument with no
                # sources gives an empty walk.
                if add_node(consumer, "argument", hop, event_index, event):
                    pending_edges.add((field.tag_id, consumer.tag_id))
            if index in expanded:           # each result is followed once (as in the gate)
                for input_id in fetch_inputs.get(index, ()):
                    pending_edges.add((input_id, field.tag_id))
                continue
            expanded.add(index)
            if origin.fetched_by is None:   # cannot follow past this result: never clean
                truncated = True
                continue
            fetch = events[origin.fetched_by]
            follow = []
            for input_tag in sorted(lookup_arguments(fetch), key=lambda t: t.path):
                input_sources = tuple(fetch.evidence.get(input_tag.path, ()))
                if any(s.source_tag_id is not None for s in input_sources):
                    follow.append((origin.fetched_by, input_tag, input_sources, hop + 1))
            fetch_inputs[index] = [item[1].tag_id for item in follow]
            for input_id in fetch_inputs[index]:
                pending_edges.add((input_id, field.tag_id))
            if follow and hop + 1 >= max_hops:
                truncated = True            # more history exists beyond the hop cap
                continue
            queue.extend(follow)

    edges = tuple(sorted(e for e in pending_edges if e[0] in nodes and e[1] in nodes))
    return Walk(tuple(nodes.values()), edges, truncated, first_strong_batch,
                lifted_part_flags(events, nodes.values()))


PART_FLAGS = ("has_forgery", "has_mimicry", "leaf_forged", "has_anomaly")


def lifted_part_flags(events: Sequence[Event], nodes: Any) -> dict[str, dict[str, bool]]:
    """For each node that is a response field: the flags its own parts (``path.@...``) carry
    and the field does not. The same lift the gate applies (``gate_detector._with_part_flags``),
    so a forged row inside a field shows on the field in WL too."""
    out: dict[str, dict[str, bool]] = {}
    for node in nodes:
        if node.event_index < 0 or node.event_index >= len(events):
            continue
        event = events[node.event_index]
        if event.direction != "post":
            continue
        prefix = node.tag.path + ".@"
        parts = [t for t in event.tags if t.path.startswith(prefix)]
        raised = {name: True for name in PART_FLAGS
                  if not getattr(node.tag, name, False) and any(getattr(p, name, False) for p in parts)}
        if raised:
            out[node.node_id] = raised
    return out
