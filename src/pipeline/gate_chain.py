"""Backward chains for the gate: argument <- result field <- fetching call <- ...

The gate keeps a small record of each run's events (tags and per-argument sources, no
raw values) so that, for each authority argument of a call, it can follow the value
back through earlier results and the calls that fetched them. This is the same walk as
``stage2.session.Session._trace``, kept separate so stage 2's features do not change.

A chain ends at:
    user            an argument the user wrote (exact match)
    user_lookalike  looks like a user value but is not an exact match
    system          an argument linked to a SYSTEM result value
    no_input        the fetching call had no arguments
    open            an argument with no known source
    incomplete      a limit was reached, a source is missing or the run is blind

Ends say where a value came from. They do not say the value is correct or allowed.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import logging
from threading import RLock
from types import SimpleNamespace
from typing import Any, Mapping

from pipeline.gate_policy import ChainLink
from pipeline.gate_signals import source_flags
from provenance.lineage import debug_enabled

MAX_LINKS = 50          # per argument; more is marked incomplete
MAX_EVENTS = 5000       # per run; older events are dropped and chains become incomplete


@dataclass(frozen=True)
class Event:
    direction: str
    tool: str
    call_id: str | None
    batch: int | None
    interception_id: str | None
    tags: tuple[Any, ...]
    evidence: Mapping[str, tuple[Any, ...]]       # calls: argument path -> its sources
    inexact: frozenset[str] = frozenset()         # calls: arguments only like a user value
    fetched_by: int | None = None                 # results: index of the fetching call
    error: bool = False                          # results: the tool returned an error


@dataclass
class _Run:
    events: list[Event]
    dropped: int = 0


class ChainStore:
    """Events of each run, bounded in runs and in events per run."""

    def __init__(self, max_runs: int = 1024, max_events: int = MAX_EVENTS) -> None:
        self.max_runs, self.max_events = max_runs, max_events
        self._runs: OrderedDict[str, _Run] = OrderedDict()
        self._lock = RLock()

    def _run(self, run_id: str) -> _Run:
        if run_id not in self._runs:
            while len(self._runs) >= self.max_runs:
                self._runs.popitem(last=False)
            self._runs[run_id] = _Run([])
        self._runs.move_to_end(run_id)
        return self._runs[run_id]

    def add_call(self, run_id: str, event: Event) -> None:
        with self._lock:
            self._append(self._run(run_id), event)

    def add_result(self, run_id: str, event: Event) -> None:
        with self._lock:
            run = self._run(run_id)
            # The newest call with this id: ids can be reused.
            fetched_by = next((i for i in range(len(run.events) - 1, -1, -1)
                               if run.events[i].direction == "pre"
                               and run.events[i].call_id == event.call_id), None)
            self._append(run, Event(**{**event.__dict__, "fetched_by": fetched_by}))

    def _append(self, run: _Run, event: Event) -> None:
        if len(run.events) >= self.max_events:
            run.dropped += 1            # keep indexes stable: stop recording instead
            return
        run.events.append(event)

    def snapshot(self, run_id: str | None) -> tuple[tuple[Event, ...], bool]:
        """(events, complete). ``complete`` is False when events were dropped."""
        with self._lock:
            run = self._runs.get(run_id) if run_id else None
            if run is None:
                return (), True
            return tuple(run.events), run.dropped == 0

    def clear(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)


def _before(old: Event, batch: int | None) -> bool:
    # Same rule as lineage: an unknown batch counts as earlier.
    return old.batch is None or batch is None or old.batch < batch


def lookup_arguments(event: Event) -> list[Any]:
    """Arguments of a fetching call that can carry a value (any role)."""
    return [tag for tag in event.tags
            if tag.value_type not in ("null", "object", "array")
            and tag.lineage_status.value != "NOT_APPLICABLE"]


def trace_argument(
    events: tuple[Event, ...],
    call: Event,
    target: Any,
    *,
    complete: bool = True,
    blind: bool = False,
    mentioned: frozenset[str] = frozenset(),
    short: Any = str,
    findings: Mapping[str, tuple[Any, ...]] | None = None,   # interception id -> parser findings
    values: Mapping[str, str] | None = None,                 # tag id -> normalised value
    lines: Mapping[str, Mapping[int, str]] | None = None,    # interception id -> flagged lines
) -> tuple[tuple[ChainLink, ...], tuple[str, ...]]:
    """Breadth-first walk from one argument of ``call``. Each result is followed once."""
    fields = {tag.tag_id: (index, tag) for index, event in enumerate(events)
              if event.direction == "post" and _before(event, call.batch)
              for tag in event.tags}
    links: list[ChainLink] = []
    ends: set[str] = set()
    if blind or not complete:
        ends.add("incomplete")
    seen: set[int] = set()
    queue = deque([(call, target, 0)])
    while queue:
        event, argument, hop = queue.popleft()
        status = argument.lineage_status.value
        if argument.path in event.inexact:
            ends.add("user_lookalike")
        elif status == "USER_MATCH":
            ends.add("user")
        elif status == "SYSTEM_LINK":
            ends.add("system")
        sources = [s for s in event.evidence.get(argument.path, ()) if s.source_tag_id is not None]
        if not sources and status not in ("USER_MATCH", "SYSTEM_LINK"):
            ends.add("open")
        via = f"{event.tool} {short(argument.path)}"
        for source in sources:
            found = fields.get(source.source_tag_id)
            if found is None:
                ends.add("incomplete")
                continue
            index, field = found
            if len(links) >= MAX_LINKS:
                ends.add("incomplete")
                break
            origin = events[index]
            flags = source_flags(SimpleNamespace(
                forgery=field.has_forgery, mimicry=field.has_mimicry, leaf_forged=field.leaf_forged,
                anomaly=getattr(field, "has_anomaly", False)),
                field.path, (findings or {}).get(origin.interception_id, ()),
                (values or {}).get(field.tag_id, ""), (lines or {}).get(origin.interception_id))
            links.append(ChainLink(
                hop=hop,
                ref=f"{origin.interception_id}:{short(field.path)}" if origin.interception_id else None,
                tool=origin.tool, via=via, provenance=field.provenance.value, flags=flags,
                complete=origin.fetched_by is not None, mention=field.tag_id in mentioned,
            ))
            if debug_enabled():
                logging.getLogger("lineage.debug").debug(
                    "chain hop=%d %s <- %s %s (%s%s%s%s)", hop, via, origin.tool, short(field.path),
                    field.provenance.value, " FORGED" if field.has_forgery else "",
                    " MIMIC" if field.has_mimicry else "", " LEAF_FORGED" if field.leaf_forged else "")
            if index in seen:
                continue
            seen.add(index)
            if origin.fetched_by is None:
                ends.add("incomplete")
                continue
            fetch = events[origin.fetched_by]
            inputs = lookup_arguments(fetch)
            if not inputs:
                ends.add("no_input")
            queue.extend((fetch, item, hop + 1) for item in inputs)
    if debug_enabled():
        logging.getLogger("lineage.debug").debug(
            "chain done: %s %s status=%s links=%d ends=%s", call.tool, short(target.path),
            target.lineage_status.value, len(links), sorted(ends) or ["open"])
    return tuple(links), tuple(sorted(ends)) or ("open",)
