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
(``gate_chain.trace_argument``) with two differences: the walk itself lives in ``wl_stage.walk`` (shared
with the WL stage, so both see the same graph); this module adds the findings.

"First entry" is the visited result field in the EARLIEST event. Following a clean-looking
RUN_LINK back past the agent's own harmless call to that field is the whole point
(laundering, PLAN E17): the gate stops believing the chain was clean, the tracer does not.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import re
from typing import Any

from parser.inner import canonical_key
from pipeline.gate_chain import Event
from wl_stage.walk import TraceNode, strong_count, walk_backward, weak_count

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
    part_flags: Any = None                  # wl_stage.walk: response parts' flags, for WL labels

    @property
    def empty(self) -> bool:
        """True when no source was found (agent-written value, PLAN E9)."""
        return not self.nodes


def _val(x: Any) -> Any:
    return getattr(x, "value", x)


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
    walk = walk_backward(events, call_event, argument.path, evidence,
                         max_hops=config.max_trace_hops, max_nodes=config.max_trace_nodes)
    nodes = {n.node_id: n for n in walk.nodes}
    edges, truncated, first_strong_batch = walk.edges, walk.truncated, walk.first_strong_batch
    field_nodes = [n for n in nodes.values() if n.kind == "field"]
    # Earliest event first; for a tie the deeper hop, then the path (deterministic).
    first = min(field_nodes, key=lambda n: (n.event_index, -n.hop, n.tag.path), default=None)

    strong_total = sum(strong_count(n.tag) for n in field_nodes)
    weak_total = sum(weak_count(n.tag) for n in field_nodes)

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
                         and (strong_count(first.tag) > 0 or first_in_text))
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
    return TraceVisit(findings, record, tuple(nodes.values()), edges, walk.part_flags)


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
