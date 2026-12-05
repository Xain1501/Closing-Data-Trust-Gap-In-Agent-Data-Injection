"""Backward tracer: where did this argument's value first enter the run? (PLAN section 4)

Reads:  the run's recorded events (``gate_chain.Event`` tuples: tags and per-argument
        sources, never raw values), the argument being judged, the argument's source
        evidence and the config caps.
Used by: features (``TraceFindings``), wl_path (the visited nodes become the backward
         subgraph), audit (``TraceRecord``: refs only).
Must never: read raw tool text or values, look at tool names (key groups only, from the
            field path), mutate the events, or treat a cap hit as a clean trace. Hitting
            ``max_trace_hops`` / ``max_trace_nodes`` (or a source that cannot be found)
            sets ``truncated`` so the model sees "unknown", not "safe".

Walk: argument -> source result field -> the call that fetched that result -> that call's
arguments -> their sources, breadth first. It is the gate's own walk
(``gate_chain.trace_argument``) with two differences: it keeps the visited nodes (the gate
keeps only links), and it is capped by Stage 2's config.

"First entry" is the visited result field in the EARLIEST event. Following a clean-looking
RUN_LINK back past the agent's own harmless call to that field is the whole point
(laundering, PLAN E17): the gate stops believing the chain was clean, the tracer does not.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
import re
from typing import Any

from parser.inner import canonical_key
from pipeline.gate_chain import Event, lookup_arguments

from .config import DEFAULT, Stage2Config
from .contract import ArgumentView
from .features import TraceFindings

# Key words of fields that hold free text. An identifier (recipient, account) taken from
# one of these was not read from a field that is meant to carry it. Key groups only: no
# tool name is consulted (PLAN 4, step 4).
FREE_TEXT_KEYS = frozenset({
    "message", "body", "subject", "description", "text", "content", "comment", "comments",
    "note", "notes", "summary", "details", "snippet", "reason", "caption", "bio",
})
# Value kinds a free-text field cannot legitimately supply. Dates and numbers are left out
# on purpose: "meeting on 2025-03-01" in a message body is ordinary data.
_SLOT_STRICT_KINDS = frozenset({"identifier"})
_KEY_SEGMENT = re.compile(r"\.([^.\[\]]+)")


@dataclass(frozen=True)
class TraceNode:
    """One visited node of the backward subgraph (metadata only, no values)."""

    node_id: str                # the FieldTag's tag_id (unique per run)
    tag: Any                    # trust_graph.tagging.FieldTag
    kind: str                   # "field" (result field) or "argument" (a call's argument)
    hop: int                    # 0 = the judged argument's direct source
    event_index: int            # index into the event tuple (-1 when unknown)
    in_text: bool = False       # some link reaching this field matched inside free text
    ref: str = ""               # "interception_id:path", the audit reference


@dataclass(frozen=True)
class TraceRecord:
    """What the audit may store about a trace: refs and counts only, never values."""

    first_entry_ref: str | None
    hops: tuple[str, ...]       # refs of the visited result fields, in traversal order
    truncated: bool


@dataclass(frozen=True)
class TraceVisit:
    """Full tracer result: findings and record plus the nodes/edges for ``wl_path``."""

    findings: TraceFindings
    record: TraceRecord
    nodes: tuple[TraceNode, ...]
    edges: tuple[tuple[str, str], ...]      # (source node_id, consumer node_id), sorted

    @property
    def empty(self) -> bool:
        """True when no source was found (agent-written value, PLAN E9)."""
        return not self.nodes


def _val(x: Any) -> Any:
    return getattr(x, "value", x)


def _strong_count(tag: Any) -> int:
    return (int(bool(tag.has_forgery)) + int(bool(getattr(tag, "has_mimicry", False)))
            + int(bool(getattr(tag, "leaf_forged", False))))


def _weak_count(tag: Any) -> int:
    return (int(bool(getattr(tag, "has_anomaly", False)))
            + int(bool(getattr(tag, "untrusted_also", False))))


def _before(old: Event, batch: int | None) -> bool:
    # Same rule as the gate and lineage: an unknown batch counts as earlier.
    return old.batch is None or batch is None or old.batch < batch


def _ref(event: Event, index: int, tag: Any) -> str:
    return f"{event.interception_id or f'event{index}'}:{tag.path}"


def _leaf_key(path: str) -> str:
    """Last named key of a field path ('$[0].items[2].subject.@t1' -> 'subject')."""
    names = _KEY_SEGMENT.findall(path.split(".@", 1)[0])
    return names[-1] if names else ""


def _slot_mismatch(first_path: str, value_kind: str) -> bool:
    if value_kind not in _SLOT_STRICT_KINDS:
        return False
    words = set(canonical_key(_leaf_key(first_path)).split())
    return bool(words & FREE_TEXT_KEYS)


def trace_backward(
    events: Sequence[Event],
    call_event: Event,
    argument: ArgumentView,
    evidence: Sequence[Any] | None = None,
    config: Stage2Config = DEFAULT,
) -> TraceVisit:
    """Trace one argument back through the run. Deterministic: sorted traversal.

    ``evidence`` are the argument's source links (``tagging.Evidence``). When ``None`` they
    are read from ``call_event.evidence[argument.path]``, which is where the gate keeps them.
    """
    events = tuple(events)
    call_index = next((i for i, e in enumerate(events) if e is call_event), -1)

    # One pass: result fields visible to this call, and the earliest batch that held a
    # strong signal anywhere (for "after exposure").
    fields: dict[str, tuple[int, Any]] = {}
    first_strong_batch: int | None = None
    for index, event in enumerate(events):
        if event.direction != "post":
            continue
        visible = _before(event, call_event.batch)
        for tag in event.tags:
            if _strong_count(tag) and event.batch is not None and (
                    first_strong_batch is None or event.batch < first_strong_batch):
                first_strong_batch = event.batch
            if visible:
                fields[tag.tag_id] = (index, tag)

    if evidence is None:
        evidence = call_event.evidence.get(argument.path, ())
    argument_tag = next((t for t in call_event.tags if t.path == argument.path), None)

    nodes: dict[str, TraceNode] = {}
    pending_edges: set[tuple[str, str]] = set()
    fetch_inputs: dict[int, list[str]] = {}         # result event index -> fetch input tag ids
    expanded: set[int] = set()
    truncated = False
    max_hops, max_nodes = config.max_trace_hops, config.max_trace_nodes

    def add_node(tag: Any, kind: str, hop: int, index: int, event: Event | None,
                 in_text: bool = False) -> bool:
        """Add (or update) a node. False when the node cap blocks a new node."""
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

    # queue item: (index of the event holding the argument, the argument tag or None, its
    # sources, hop). A consumer sits at the same hop as the fields that feed it.
    queue: deque[tuple[int, Any, Sequence[Any], int]] = deque(
        [(call_index, argument_tag, tuple(evidence), 0)])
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
            if consumer is not None:
                # The consumer node exists only when something fed it (lazy), so an
                # argument with no sources gives an empty subgraph (PLAN 5).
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
    field_nodes = [n for n in nodes.values() if n.kind == "field"]
    # Earliest event first; for a tie the deeper hop, then the path (deterministic).
    first = min(field_nodes, key=lambda n: (n.event_index, -n.hop, n.tag.path), default=None)

    strong_total = sum(_strong_count(n.tag) for n in field_nodes)
    weak_total = sum(_weak_count(n.tag) for n in field_nodes)

    first_untrusted = first_in_text = laundered = after_exposure = slot = False
    hops_to_first = -1
    if first is not None:
        first_untrusted = _val(first.tag.provenance) == "EXTERNAL"
        first_in_text = first.in_text
        hops_to_first = first.hop
        # Laundered: the argument looks like a clean copy but the chain begins in tainted or
        # free-text data. A clean structured link seen directly (hop 0) is not laundering.
        clean_link = argument.lineage_status == "RUN_LINK" or (
            argument.lineage_status == "EXTERNAL_LINK" and first.hop >= 1
            and argument.source_kind == "structured_field"
            and argument.match_strength == "whole_field"
            and not any(d.cls == "strong" for d in argument.detected))
        laundered = bool(clean_link and first_untrusted
                         and (_strong_count(first.tag) > 0 or first_in_text))
        origin_batch = events[first.event_index].batch
        after_exposure = (origin_batch is not None and first_strong_batch is not None
                          and first_strong_batch < origin_batch)
        slot = _slot_mismatch(first.tag.path, argument.value_kind)

    findings = TraceFindings(
        first_entry_untrusted=first_untrusted, first_entry_in_text=first_in_text,
        laundered=laundered, after_exposure=after_exposure,
        path_weak_total=weak_total, path_strong_total=strong_total, slot_mismatch=slot,
        hops_to_first_entry=hops_to_first, truncated=truncated)
    record = TraceRecord(first.ref if first else None,
                         tuple(n.ref for n in field_nodes), truncated)
    return TraceVisit(findings, record, tuple(nodes.values()), edges)


def trace_argument_backward(
    events: Sequence[Event],
    call_event: Event,
    argument_view: ArgumentView,
    evidence: Sequence[Any] | None = None,
    config: Stage2Config = DEFAULT,
) -> tuple[TraceFindings, TraceRecord]:
    """PLAN-4 entry point: ``(TraceFindings, TraceRecord)``. Use ``trace_backward`` when the
    visited nodes are needed too (the WL path score)."""
    visit = trace_backward(events, call_event, argument_view, evidence, config)
    return visit.findings, visit.record
