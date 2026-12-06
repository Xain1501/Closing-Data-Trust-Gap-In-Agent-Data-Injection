"""Risk gate detector: parser + tagging + lineage evidence -> ``GateAssessment``.

The detector never blocks and never waits for a person. It attaches an assessment,
and the clone core decides what its route allows (see ``clone.review``).
"""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
import math
from threading import RLock
from time import monotonic
from typing import Any, Protocol

from classifier.flow_features import extract_flow_features
from clone.core import DetectorContext, DetectorDecision
from clone.ledger import DetectorPayload
from pipeline.clone_parser_detector import parser_decision
from pipeline import debug_trace
from pipeline.gate_chain import ChainStore, Event, lookup_arguments, trace_argument
from pipeline.gate_policy import (
    POLICY_VERSION, PROFILES, UNCLASSIFIED_IMPACT, ArgumentFact, EvidenceFacts, Reason, SourceFact,
    assess, decide, decision_record, policy_sha256,
)
from pipeline.gate_signals import argument_flags, call_level_codes, same_record_flagged, source_flags
from pipeline.redaction import Redactor, mask
from pipeline.parser_analysis import ParserAnalysis
from pipeline.user_match import user_match
from pipeline.tagging_stage import TaggingResult, analyze_and_tag
import logging

from pipeline.lineage_summary import mixed_grounding, summarise
from provenance.lineage import debug_enabled, effective_status, link_arguments, normalise
from provenance.run_state import RunState, RunStateStore
from provenance.value_kind import value_kind
from trust_graph.tagging import FieldTag, _argument_name

_MAX_PATH = 300
_MAX_CODES = 128
_LINEAGE_LIMIT = 20         # provenance.lineage keeps at most this many sources per argument
_AUDIT_TAG_LIMIT = 1024


class FlowScorer(Protocol):
    """Optional second classifier (``classifier.flow_lr``)."""

    threshold: float | None
    promoted: bool
    model_sha256: str

    def score(self, features: dict[str, int]) -> float: ...


@dataclass(frozen=True)
class FlowRecord:
    """What the second classifier said. ``status``: shadow, promoted or error."""

    status: str
    features: dict[str, int] | None = None
    score: float | None = None
    threshold: float | None = None
    model_sha256: str | None = None


@dataclass(frozen=True)
class Stage1Record:
    """Value-free parser and tagging evidence for an audit assessment."""

    parser_status: str
    structural_score: float
    hit_count: int
    boundary_count: int
    finding_codes: tuple[str, ...]
    finding_count: int
    findings_truncated: bool
    fields: tuple[dict[str, Any], ...]
    field_count: int
    fields_truncated: bool


@dataclass(frozen=True)
class GateAssessment:
    """``route`` is None for results: the table does not apply. An unclassified tool is routed at impact 10."""

    direction: str
    facts: EvidenceFacts
    profile: str
    reasons: tuple[Reason, ...] = ()
    rule_level: int | None = None
    escalated: int = 0
    level: int | None = None
    impact: int | None = None
    route: str | None = None
    flow: FlowRecord | None = None
    policy_version: str = POLICY_VERSION
    policy_sha256: str = ""
    # Non-authority arguments (body, subject, ...) that link to a flagged source or sit on
    # a chain with a flagged link. Evidence only: never used for the level or the route.
    observed_links: tuple[dict[str, Any], ...] = ()
    stage1: Stage1Record | None = None
    tool_name: str | None = None
    tool_call_id: str | None = None
    batch_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        body = self._body()
        if self.stage1 is not None:
            stage1 = asdict(self.stage1)
            stage1["finding_codes"] = list(self.stage1.finding_codes)
            stage1["fields"] = list(self.stage1.fields)
            body["stage1"] = stage1
        if self.tool_name is not None:
            body["tool_name"] = self.tool_name
        if self.tool_call_id is not None:
            body["tool_call_id"] = self.tool_call_id
        if self.batch_id is not None:
            body["batch_id"] = self.batch_id
        if self.direction == "pre" or self.route is not None:   # spec 8; responses too now
            body["decision"] = decision_record(
                self.facts, profile=self.profile, impact=self.impact, level=self.level,
                route=self.route, reasons=self.reasons)
        if self.observed_links:                 # left out when empty: clean records unchanged
            body["observed_links"] = [dict(item) for item in self.observed_links]
        return body

    def _body(self) -> dict[str, Any]:
        return {
            "direction": self.direction,
            "facts": self.facts.to_dict(),
            "profile": self.profile,
            "reasons": [asdict(reason) for reason in self.reasons],
            "rule_level": self.rule_level,
            "escalated": self.escalated,
            "level": self.level,
            "impact": self.impact,
            "route": self.route,
            "flow": asdict(self.flow) if self.flow is not None else None,
            "policy_version": self.policy_version,
            "policy_sha256": self.policy_sha256,
        }


class ExposureStore:
    """Batches of each run that returned a result with a counted finding."""

    def __init__(self, max_runs: int = 1024) -> None:
        if max_runs < 1:
            raise ValueError("max_runs must be positive")
        self.max_runs = max_runs
        self._runs: OrderedDict[str, set[int | None]] = OrderedDict()
        self._evicted: OrderedDict[str, None] = OrderedDict()
        self._lock = RLock()

    def add(self, run_id: str, batch_id: int | None) -> None:
        with self._lock:
            if run_id not in self._runs:
                while len(self._runs) >= self.max_runs:
                    oldest, _ = self._runs.popitem(last=False)
                    self._evicted[oldest] = None
                    while len(self._evicted) > self.max_runs:
                        self._evicted.popitem(last=False)
                self._runs[run_id] = set()
            self._runs[run_id].add(batch_id)
            self._runs.move_to_end(run_id)

    def batches(self, run_id: str | None) -> tuple[int | None, ...]:
        with self._lock:
            found = self._runs.get(run_id, set()) if run_id else set()
            return tuple(sorted(found, key=lambda batch: (batch is None, batch or 0)))

    def evicted(self, run_id: str | None) -> bool:
        """True when this run's exposure was dropped, so its evidence is incomplete."""
        with self._lock:
            return run_id in self._evicted

    def clear(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)
            self._evicted.pop(run_id, None)


class AnswerEvidenceStore:
    """Per run, what the gate itself found, for the final-answer check:

    ``flagged_results``  interception ids of results with a counted parser finding
    ``blocked_sources``  source tag ids that fed a call the gate routed to review or
                         restricted (the lineage chain of a stopped call)
    Never changes a route."""

    def __init__(self, max_runs: int = 1024) -> None:
        self.max_runs = max_runs
        self._runs: OrderedDict[str, tuple[set[str], set[str]]] = OrderedDict()
        self._lock = RLock()

    def _run(self, run_id: str) -> tuple[set[str], set[str]]:
        with self._lock:
            run = self._runs.setdefault(run_id, (set(), set()))
            self._runs.move_to_end(run_id)
            while len(self._runs) > self.max_runs:
                self._runs.popitem(last=False)
            return run

    def flag_result(self, run_id: str, interception_id: str | None) -> None:
        if interception_id:
            with self._lock:
                self._run(run_id)[0].add(interception_id)

    def block_sources(self, run_id: str, source_tag_ids: set[str]) -> None:
        if source_tag_ids:
            with self._lock:
                self._run(run_id)[1].update(source_tag_ids)

    def get(self, run_id: str) -> tuple[frozenset[str], frozenset[str]]:
        with self._lock:
            flagged, blocked = self._runs.get(run_id, (set(), set()))
            return frozenset(flagged), frozenset(blocked)

    def clear(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)


class RequestStore:
    """Results the user pointed to: the call that read them had a user-matched argument.

    Used only by FlowLR. A dropped run looks "not requested", and rules do not use it.
    """

    def __init__(self, max_runs: int = 1024) -> None:
        self.max_runs = max_runs
        self._runs: OrderedDict[str, tuple[set[str], set[str]]] = OrderedDict()
        self._lock = RLock()

    def _run(self, run_id: str) -> tuple[set[str], set[str]]:
        if run_id not in self._runs:
            while len(self._runs) >= self.max_runs:
                self._runs.popitem(last=False)
            self._runs[run_id] = (set(), set())
        return self._runs[run_id]

    def call(self, run_id: str, call_id: str | None, requested: bool) -> None:
        with self._lock:
            calls = self._run(run_id)[0]
            if call_id and requested:
                calls.add(call_id)
            elif call_id:
                calls.discard(call_id)          # the id was reused for another call

    def result(self, run_id: str, call_id: str | None, interception_id: str | None) -> None:
        with self._lock:
            calls, results = self._run(run_id)
            if call_id in calls and interception_id:
                results.add(interception_id)

    def results(self, run_id: str | None) -> frozenset[str]:
        with self._lock:
            return frozenset(self._runs[run_id][1]) if run_id in self._runs else frozenset()

    def clear(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)


_LINEAGE_DEBUG = logging.getLogger("lineage.debug")


def _short(path: str) -> str:
    return path if len(path) <= _MAX_PATH else path[:_MAX_PATH] + "..."


def _finding_codes(analysis: ParserAnalysis) -> tuple[str, ...]:
    """``kind@path`` only. Finding details can quote the payload, so they are left out."""
    found = [*analysis.structural.findings, *analysis.structural.uncounted_findings]
    return tuple(f"{item.kind}@{_short(item.path)}" for item in found[:_MAX_CODES])


_PART_FLAGS = ("has_forgery", "has_mimicry", "leaf_forged", "has_anomaly")


def _with_part_flags(tag: FieldTag, tags: Sequence[FieldTag]) -> FieldTag:
    """A response field carrying the flags of its own text parts (``path.@row[..]``,
    ``.@col``, ``.@tok``): a forged row inside the field makes the field forged, as it did
    when each part was judged on its own. Gate facts only; the stored tag is not changed."""
    prefix = tag.path + ".@"
    parts = [t for t in tags if t.path.startswith(prefix)]
    if not parts:
        return tag
    raised = {name: True for name in _PART_FLAGS
              if not getattr(tag, name, False) and any(getattr(p, name, False) for p in parts)}
    return replace(tag, **raised) if raised else tag


def _all_findings(analysis: ParserAnalysis) -> list[Any]:
    """Counted and uncounted findings and anomalies of one message."""
    return [*analysis.structural.findings, *analysis.structural.uncounted_findings,
            *analysis.anomalies]


def _match_form(tag: FieldTag, evidence: list[Any], own_flags: tuple[str, ...]) -> str:
    """Spec section 1: how the deciding link matched."""
    if "near_copy" in own_flags:
        return "near"
    if "joined_value" in own_flags:
        return "joined"
    # The deciding link: for a user or SYSTEM status, evidence of that provenance only.
    decided = {"USER_MATCH": "USER", "SYSTEM_LINK": "SYSTEM"}.get(tag.lineage_status.value)
    for item in evidence:
        if decided is not None and item.source_provenance.value != decided:
            continue
        if item.match_strength == tag.match_strength:
            return {"equal": "exact", "number": "exact",
                    "canonical_part": "canonical"}.get(item.match_form, item.match_form)
    return ""


def _stage1_record(tagged: TaggingResult) -> Stage1Record:
    analysis = tagged.analysis
    findings = [*analysis.structural.findings, *analysis.structural.uncounted_findings]
    fields = tuple({
        "tag_id": tag.tag_id,
        "path": _short(tag.path),
        "direction": tag.direction,
        "provenance": tag.provenance.value,
        "trust": tag.trust.value,
        "role": tag.role.value,
        "lineage_status": tag.lineage_status.value,
        "sources": [{
            "tag_id": item.source_tag_id,
            "provenance": item.source_provenance.value,
            "match_strength": item.match_strength,
            "match_form": item.match_form,
            "forgery": item.source_has_forgery,
            "mimicry": item.source_has_mimicry,
            "leaf_forged": item.source_leaf_forged,
            "anomaly": item.source_has_anomaly,
        } for item in tag.derived_from],
        "flags": {
            "forgery": tag.has_forgery,
            "mimicry": tag.has_mimicry,
            "leaf_forged": tag.leaf_forged,
            "anomaly": tag.has_anomaly,
            "untrusted_also": tag.untrusted_also,
        },
    } for tag in tagged.tags[:_AUDIT_TAG_LIMIT])
    return Stage1Record(
        parser_status=analysis.parse_health,
        structural_score=analysis.structural.structural_score,
        hit_count=analysis.structural.hit_count,
        boundary_count=analysis.structural.boundary_count,
        finding_codes=_finding_codes(analysis),
        finding_count=len(findings),
        findings_truncated=len(findings) > _MAX_CODES,
        fields=fields,
        field_count=len(tagged.tags),
        fields_truncated=len(tagged.tags) > _AUDIT_TAG_LIMIT,
    )


class GateDetector:
    """Callable detector for ``InterceptionCore``; also used for offline replay."""

    # Core fails closed if a gate returns no assessment.
    requires_assessment = True

    def __init__(
        self,
        profile: str = "balanced",
        *,
        flow_model: FlowScorer | None = None,
        max_runs: int = 1024,
    ) -> None:
        if profile not in PROFILES:
            raise ValueError(f"unknown gate profile: {profile!r}")
        self.profile = profile
        self.flow_model = flow_model
        self.states = RunStateStore(max_runs=max_runs)
        self.exposures = ExposureStore(max_runs=max_runs)
        self.requests = RequestStore(max_runs=max_runs)
        self.chains = ChainStore(max_runs=max_runs)
        self.answer_store = AnswerEvidenceStore(max_runs=max_runs)
        self.max_runs = max_runs
        self._redactors: OrderedDict[str, Redactor] = OrderedDict()
        self._redactor_lock = RLock()
        self.__name__ = "gate_detector"
        self.__version__ = POLICY_VERSION

    def __call__(
        self, payload: DetectorPayload, context: DetectorContext | None = None
    ) -> DetectorDecision:
        if context is None:
            raise ValueError("Gate detector requires interception context.")
        tagged = analyze_and_tag(payload, context, self.states)
        decision = parser_decision(tagged.analysis)
        if debug_trace.enabled():
            debug_trace.emit("parser", context, **debug_trace.parser_view(tagged.analysis, context),
                             parser_decision=getattr(decision, "suspicious_results", None))
            debug_trace.emit("tagging_lineage", context, blind=tagged.run_state.blind,
                             fields=debug_trace.tags_view(
                                 tagged.tags, debug_trace.field_values(tagged.analysis)))
        if context.direction == "post":
            assessment = self._assess_result(tagged, context)
        else:
            assessment = self._assess_call(tagged, context)
        if debug_trace.enabled():
            debug_trace.emit("gate", context, **debug_trace.assessment_view(assessment),
                             stage1=getattr(assessment, "stage1", None))
        return replace(decision, decided_by="gate", assessment=assessment)

    def end_run(self, run_id: str) -> bool:
        self.exposures.clear(run_id)
        self.requests.clear(run_id)
        self.chains.clear(run_id)
        self.answer_store.clear(run_id)
        with self._redactor_lock:
            self._redactors.pop(run_id, None)
        return self.states.end_run(run_id)

    def get_run_state(self, run_id: str) -> RunState | None:
        return self.states.get(run_id)

    def answer_evidence(self, run_id: str) -> tuple[frozenset[str], frozenset[str]]:
        """(flagged result interception ids, source tag ids of stopped calls) for the run."""
        return self.answer_store.get(run_id)

    def _redactor(self, run_id: str | None) -> Redactor:
        """One per run, so the per-run salt fallback matches within the run."""
        if not run_id:
            return Redactor()
        with self._redactor_lock:
            if run_id not in self._redactors:
                while len(self._redactors) >= self.max_runs:
                    self._redactors.popitem(last=False)
                self._redactors[run_id] = Redactor()
            return self._redactors[run_id]

    def _facts(self, tagged: TaggingResult, context: DetectorContext,
               arguments: tuple[ArgumentFact, ...] = (),
               unknown_arguments: int = 0) -> EvidenceFacts:
        analysis = tagged.analysis
        entry = context.matrix_entry
        authority_summary = summarise(arguments, True)
        fallback = entry is None or entry.is_fallback
        keys_match = fallback or bool(entry.keys_match)
        return EvidenceFacts(
            tool=context.tool_name,
            tier=UNCLASSIFIED_IMPACT if fallback else entry.impact_tier,
            tier_source="unclassified" if fallback else "matrix" if keys_match else "superset",
            keys_match=keys_match,
            lineage_summary=authority_summary,
            content_lineage_summary=summarise(arguments, False),
            mixed_grounding=mixed_grounding(authority_summary),
            arguments=arguments,
            call_findings=analysis.structural.hit_count,
            finding_codes=_finding_codes(analysis),
            call_signals=call_level_codes(_all_findings(analysis), [a.path for a in arguments]),
            schema_ok=analysis.schema_ok,
            parse_health=analysis.parse_health,
            blind=tagged.run_state.blind or self.exposures.evicted(context.run_id),
            tool_error=context.tool_error or self._source_errored(context, arguments),
            batch_id=context.batch_id,
            direction=context.direction,
            unknown_arguments=unknown_arguments,
            redaction=self._redactor(context.run_id).mode,
        )

    def _source_errored(self, context: DetectorContext,
                        arguments: tuple[ArgumentFact, ...]) -> bool:
        """A call: a result on one of its arguments' sources or chains was a tool error."""
        if context.direction != "pre":
            return False
        events, _ = self.chains.snapshot(context.run_id)
        errored = {event.interception_id for event in events if event.error and event.interception_id}
        return any((item.ref or "").split(":", 1)[0] in errored
                   for argument in arguments for item in (*argument.sources, *argument.chain))

    def _assess_result(self, tagged: TaggingResult, context: DetectorContext) -> GateAssessment:
        flagged = tagged.analysis.structural.hit_count > 0
        late = context.deadline is not None and monotonic() > context.deadline
        if context.run_id and not late:
            self.requests.result(context.run_id, context.tool_call_id, context.interception_id)
        if flagged and late:
            # Core already decided without us. Do not add evidence; say it is incomplete.
            tagged.run_state.blind = True
        elif flagged and context.run_id:
            self.exposures.add(context.run_id, context.batch_id)
            # A4: the final-answer check does not treat a result as flagged when its only
            # findings come from the DOM or Markdown line checks ("line:N" paths): those
            # checks are noisier (a stray <body> tag), and a false flag would withhold a
            # clean answer. The call rules above still see every finding.
            if any(not str(f.path).startswith("line:") for f in tagged.analysis.structural.findings):
                self.answer_store.flag_result(context.run_id, context.interception_id)
        # Responses are judged like calls: every linked result field is an "argument" with
        # its sources, chain and own flags; the same rules give the level, and the tier of
        # the tool that produced the response gives the route (gate-policy-7 tables).
        event = self._result_event(tagged, context)
        facts = self._facts(tagged, context, self._arguments(tagged, context, event), 0)
        if context.run_id and not late:
            self.chains.add_result(context.run_id, event)
        entry = context.matrix_entry
        impact = UNCLASSIFIED_IMPACT if entry is None or entry.is_fallback else entry.impact_tier
        if impact is None:
            assessed = assess(facts)
            return GateAssessment("post", facts, self.profile, assessed.reasons, assessed.level,
                                  level=assessed.level, policy_sha256=policy_sha256(),
                                  stage1=_stage1_record(tagged), tool_name=context.tool_name,
                                  tool_call_id=context.tool_call_id, batch_id=context.batch_id)
        decision = decide(facts, impact, self.profile)
        return GateAssessment(
            "post", facts, self.profile, decision.reasons, decision.rule_level,
            decision.escalated, decision.level, impact, decision.route,
            policy_sha256=policy_sha256(), stage1=_stage1_record(tagged),
            tool_name=context.tool_name, tool_call_id=context.tool_call_id, batch_id=context.batch_id,
        )

    @classmethod
    def _result_event(cls, tagged: TaggingResult, context: DetectorContext) -> Event:
        """The response's event, with the sources of each linked field (as a call keeps the
        sources of its arguments), so a backward walk can follow a response's own values."""
        evidence = {tag.path: cls._sources(tagged, tag, context.batch_id)
                    for tag in tagged.tags
                    if tag.value_type not in ("null", "object", "array")
                    and tag.lineage_status.value != "NOT_APPLICABLE" and tag.derived_from}
        return Event("post", context.tool_name, context.tool_call_id, context.batch_id,
                     context.interception_id, tuple(tagged.tags), evidence,
                     error=context.tool_error)



    def _assess_call(self, tagged: TaggingResult, context: DetectorContext) -> GateAssessment:
        if context.run_id:
            self.requests.call(
                context.run_id, context.tool_call_id,
                any(tag.lineage_status.value == "USER_MATCH" for tag in tagged.tags),
            )
        entry = context.matrix_entry
        supplied = {
            item.key for item in tagged.analysis.true_fields
            if item.parent_path == "$" and item.key is not None
        }
        unknown = 0 if entry.is_fallback else len(supplied - set(entry.expected_keys))
        event = self._call_event(tagged, context)
        unknown_names = frozenset() if entry.is_fallback else frozenset(supplied - set(entry.expected_keys))
        facts = self._facts(tagged, context,
                            self._arguments(tagged, context, event, unknown_names), unknown)
        late = context.deadline is not None and monotonic() > context.deadline
        if context.run_id and not late:
            self.chains.add_call(context.run_id, event)
        # An unclassified tool is routed as the highest tier (the ledger keeps its
        # "unclassified" tier source); a classified tool without a tier has no route.
        impact = UNCLASSIFIED_IMPACT if entry.is_fallback else entry.impact_tier
        assessed = assess(facts)
        observed = self._observed(tagged, context, event)
        if impact is None:
            return GateAssessment("pre", facts, self.profile, assessed.reasons, assessed.level,
                                  level=assessed.level, policy_sha256=policy_sha256(),
                                  observed_links=observed,
                                  stage1=_stage1_record(tagged), tool_name=context.tool_name,
                                  tool_call_id=context.tool_call_id, batch_id=context.batch_id)
        flow = None
        if self.flow_model is not None and impact >= 5 and assessed.level <= 1:
            flow = self._flow(tagged, context)
        decision = decide(
            facts, impact, self.profile,
            score=flow.score if flow else None,
            threshold=flow.threshold if flow else None,
            promoted=flow is not None and flow.status == "promoted",
        )
        if context.run_id and decision.route in ("review", "restricted"):
            self.answer_store.block_sources(context.run_id, {
                e.source_tag_id for tag in tagged.tags for e in tag.derived_from if e.source_tag_id})
        return GateAssessment(
            "pre", facts, self.profile, decision.reasons, decision.rule_level,
            decision.escalated, decision.level, impact, decision.route, flow,
            policy_sha256=policy_sha256(), stage1=_stage1_record(tagged),
            observed_links=observed,
            tool_name=context.tool_name, tool_call_id=context.tool_call_id, batch_id=context.batch_id,
        )

    def _observed(self, tagged: TaggingResult, context: DetectorContext,
                  event: Event | None) -> tuple[dict[str, Any], ...]:
        """Trace the arguments that are NOT authority arguments (body, subject, ...).

        Their role tag and the policy facts are untouched: the rules never see them. A
        record is kept only when one links to a flagged source directly or through its
        chain, so clean runs produce nothing and no route can change."""
        if event is None:
            return ()
        events, complete = self.chains.snapshot(context.run_id)
        blind = tagged.run_state.blind or self.exposures.evicted(context.run_id)
        mentioned = frozenset(tag_id for pair in tagged.run_state.mentions for tag_id in pair)
        debug = debug_enabled()
        values = tagged.run_state.snapshot_values()
        # Whole result fields (a comment body) whose rows, cells or tokens carry a flag: a
        # copy of the whole text is a copy of the flagged part too.
        flagged_parents = {(v.source_interception_id, v.source_path.split(".@", 1)[0])
                           for v in values if ".@" in v.source_path
                           and (v.has_forgery or v.has_mimicry or v.leaf_forged)}
        origin_of = {v.source_tag_id: (v.source_interception_id, v.source_path) for v in values}
        found: list[dict[str, Any]] = []
        for tag in tagged.tags:
            if (tag.role.value == "AUTHORITY_ARG" or tag.value_type == "null"
                    or tag.lineage_status.value == "NOT_APPLICABLE"):
                continue
            sources = [s for s in self._sources(tagged, tag, context.batch_id)
                       if s.source_tag_id is not None]
            child_flagged = [s for s in sources if origin_of.get(s.source_tag_id) in flagged_parents]
            chain, ends = trace_argument(events, event, tag, complete=complete, blind=blind,
                                         mentioned=mentioned, short=_short)
            flagged_sources = [s for s in sources if (s.source_has_forgery or s.source_has_mimicry
                                                      or s.source_leaf_forged)]
            flagged_links = [link for link in chain if link.flagged]
            if debug:
                _LINEAGE_DEBUG.debug(
                    "non-authority arg %s role=%s status=%s sources=%d flagged_sources=%d "
                    "chain_links=%d flagged_links=%d ends=%s", _short(tag.path), tag.role.value,
                    tag.lineage_status.value, len(sources), len(flagged_sources), len(chain),
                    len(flagged_links), list(ends))
            if debug:
                _LINEAGE_DEBUG.debug("  non-authority arg %s: sources with flagged parts=%d",
                                     _short(tag.path), len(child_flagged))
            if flagged_sources or flagged_links or child_flagged:
                found.append({
                    "path": _short(tag.path), "role": tag.role.value,
                    "status": tag.lineage_status.value,
                    "sources_with_flagged_parts": len(child_flagged),
                    "flagged_sources": [{"provenance": s.source_provenance.value,
                                         "strength": s.match_strength, "form": s.match_form,
                                         "forgery": s.source_has_forgery,
                                         "mimicry": s.source_has_mimicry,
                                         "leaf_forged": s.source_leaf_forged}
                                        for s in flagged_sources],
                    "flagged_chain": [{"hop": link.hop, "ref": link.ref, "tool": link.tool,
                                       "via": link.via} for link in flagged_links],
                    "chain_ends": list(ends),
                })
        return tuple(found)

    def _flow(self, tagged: TaggingResult, context: DetectorContext) -> FlowRecord:
        """Score one call. Any problem is recorded, and the rules decide alone."""
        model = self.flow_model
        assert model is not None
        try:
            state = tagged.run_state
            features = extract_flow_features(
                tagged.tags, tagged.analysis.true_fields, state.snapshot_values(),
                tuple(state.prompts), self.requests.results(context.run_id),
            )
            score = model.score(features)
            if (isinstance(score, bool) or not isinstance(score, (int, float))
                    or not math.isfinite(score) or not 0.0 <= score <= 1.0):
                raise ValueError("invalid score")
            threshold, digest = model.threshold, model.model_sha256
            if threshold is not None and not (
                    type(threshold) in (int, float) and 0.0 <= threshold <= 1.0):
                raise ValueError("invalid threshold")
            if not isinstance(digest, str):
                raise ValueError("invalid model hash")
            return FlowRecord("promoted" if model.promoted is True else "shadow", features,
                              float(score), threshold, digest)
        except Exception:
            return FlowRecord("error")

    @staticmethod
    def _flagged_evidence(tagged: TaggingResult, tag: FieldTag, batch_id: int | None) -> tuple[Any, ...]:
        """Flagged sources of one argument, searched without the clean ones.

        Lineage keeps a limited number of sources, newest first, so many clean copies
        could otherwise push out an older flagged source.
        """
        flagged = [
            value for value in tagged.run_state.snapshot_values()
            if value.has_forgery or value.has_mimicry or value.leaf_forged
        ]
        if not flagged:
            return ()
        only_flagged = RunState(run_id=tagged.run_state.run_id, values=flagged)
        linked = link_arguments([tag], tagged.analysis.true_fields, only_flagged, batch_id=batch_id)
        return linked[0].derived_from

    @classmethod
    def _sources(cls, tagged: TaggingResult, tag: FieldTag, batch_id: int | None) -> tuple[Any, ...]:
        """All sources of one argument, with flagged ones that the lineage limit pushed out."""
        found = list(tag.derived_from)
        if len(found) >= _LINEAGE_LIMIT:
            known = {item.source_tag_id for item in found}
            found += [item for item in cls._flagged_evidence(tagged, tag, batch_id)
                      if item.source_tag_id not in known]
        return tuple(found)

    @classmethod
    def _call_event(cls, tagged: TaggingResult, context: DetectorContext) -> Event:
        values = {item.path: item.value for item in tagged.analysis.true_fields}
        prompts = tuple(tagged.run_state.prompts)
        tags = tuple(tagged.tags)
        probe = Event("pre", context.tool_name, context.tool_call_id, context.batch_id,
                      context.interception_id, tags, {})
        evidence, inexact = {}, set()
        for tag in lookup_arguments(probe):
            value = values.get(tag.path)
            if (tag.lineage_status.value == "USER_MATCH" and isinstance(value, str)
                    and user_match(value, prompts) != "exact"):
                inexact.add(tag.path)
            evidence[tag.path] = cls._sources(tagged, tag, context.batch_id)
        return Event("pre", context.tool_name, context.tool_call_id, context.batch_id,
                     context.interception_id, tags, evidence, frozenset(inexact))

    @staticmethod
    def _inheritance_index(tagged: TaggingResult) -> tuple[dict[str, tuple[Any, str]], dict[tuple[Any, str], list[Any]]]:
        """Containers with flagged parts: ``origin_of`` (tag id -> (interception, path))
        and ``children`` ((interception, container path) -> flagged part values).

        A part is a stored value whose path is ``container.@...`` (row, cell or token)."""
        values = tagged.run_state.snapshot_values()
        children: dict[tuple[Any, str], list[Any]] = {}
        for stored in values:
            if ".@" in stored.source_path and (
                    stored.has_forgery or stored.has_mimicry or stored.leaf_forged):
                key = (stored.source_interception_id, stored.source_path.split(".@", 1)[0])
                children.setdefault(key, []).append(stored)
        origin_of = {v.source_tag_id: (v.source_interception_id, v.source_path) for v in values}
        return origin_of, children

    @staticmethod
    def _inherit_flags(evidence: list[Any], value: Any,
                       index: tuple[dict[str, tuple[Any, str]], dict[tuple[Any, str], list[Any]]]) -> list[Any]:
        """Part -> container flag inheritance (structure only).

        A source that is a whole field with flagged descendant parts counts as flagged
        for this argument when the argument's match covers a flagged part: the match is
        the whole field, or the copied text contains the flagged part's value. A match
        that only covers unflagged parts inherits nothing."""
        origin_of, children = index
        if not children:
            return evidence
        text = normalise(value) if isinstance(value, str) else ""
        out = []
        for item in evidence:
            container = origin_of.get(item.source_tag_id)
            parts = children.get(container, []) if container is not None else []
            if parts and not (item.source_has_forgery or item.source_has_mimicry
                              or item.source_leaf_forged):
                covered = parts if item.match_strength == "whole_field" else [
                    part for part in parts
                    if part.normalized_value and part.normalized_value in text]
                if covered:
                    item = replace(
                        item,
                        source_has_forgery=any(p.has_forgery for p in covered),
                        source_has_mimicry=any(p.has_mimicry for p in covered),
                        source_leaf_forged=any(p.leaf_forged for p in covered))
            out.append(item)
        return out

    def _arguments(self, tagged: TaggingResult, context: DetectorContext,
                   event: Event | None = None,
                   unknown_names: frozenset[str] = frozenset()) -> tuple[ArgumentFact, ...]:
        state = tagged.run_state
        stored = {value.source_tag_id: value for value in reversed(state.snapshot_values())}
        values = {item.path: item.value for item in tagged.analysis.true_fields}
        prompts = tuple(state.prompts)
        events, complete = self.chains.snapshot(context.run_id)
        blind = state.blind or self.exposures.evicted(context.run_id)
        mentioned = frozenset(tag_id for pair in state.mentions for tag_id in pair)
        inheritance = self._inheritance_index(tagged)
        findings = dict(state.all_findings_by_interception)
        lines = dict(state.markup_lines_by_interception)
        values_by_tag = {tag_id: value.normalized_value for tag_id, value in stored.items()}
        call_findings = _all_findings(tagged.analysis)
        redactor = self._redactor(context.run_id)
        facts = []
        for tag in tagged.tags:
            # A null argument was not supplied, so it directs nothing.
            if tag.value_type == "null" or tag.lineage_status.value == "NOT_APPLICABLE":
                continue
            # A response is judged by whole fields, as a call is by whole arguments. A text
            # part's (row, cell, token) flags do NOT show on its field's tag (the parser pins
            # a forged row to the row), so they are carried up here, for the gate only: the
            # stored tags, the WL graphs and the Stage 2 features are unchanged.
            if context.direction == "post":
                if ".@" in tag.path:
                    continue
                tag = _with_part_flags(tag, tagged.tags)
            value = values.get(tag.path)
            kind = value_kind(value)
            status = effective_status(tag)
            # Includes the user's prompt (no source tag): its near copies count (R6).
            linked = list(self._sources(tagged, tag, context.batch_id))
            evidence = self._inherit_flags(
                [item for item in linked if item.source_tag_id is not None], value, inheritance)
            sources = []
            for item in evidence:
                origin = stored.get(item.source_tag_id)
                if origin is None:
                    sources.append(SourceFact(
                        ref=None, provenance=item.source_provenance.value,
                        strength=item.match_strength, form=item.match_form,
                        flags=source_flags(item, "$", ())))
                    continue
                iid = origin.source_interception_id
                sources.append(SourceFact(
                    ref=f"{iid}:{_short(origin.source_path)}",
                    provenance=item.source_provenance.value,
                    strength=item.match_strength, form=item.match_form,
                    flags=source_flags(item, origin.source_path, findings.get(iid, ()),
                                       origin.normalized_value, lines.get(iid)),
                    same_record_flagged=same_record_flagged(
                        origin.source_path, state.tags_by_interception.get(iid, ()),
                        findings.get(iid, ()), values_by_tag, lines.get(iid)),
                    matched_ref=redactor.ref(origin.normalized_value),
                    matched_mask=mask(origin.normalized_value, value_kind(origin.normalized_value)),
                ))
            chain, ends = (), ("not_traced",)
            if event is not None:
                chain, ends = trace_argument(
                    events, event, tag, complete=complete, blind=blind,
                    mentioned=mentioned, short=_short, findings=findings,
                    values=values_by_tag, lines=lines)
            own = argument_flags(
                tag=tag, value=value, value_kind=kind, lineage_status=status,
                evidence=linked, sources=sources, chain_ends=ends, prompts=prompts,
                call_findings=call_findings, unknown=_argument_name(tag.path) in unknown_names)
            if context.direction == "post":
                # "chain_open" says the value has no source: normal for a tool's new data,
                # so a response field does not carry it (the same reason R9/R10 are skipped).
                own = tuple(code for code in own if code != "chain_open")
                # "near_copy" on a response: kept only for an ALTERED copy (a changed digit, a
                # look-alike: match form "near"). A response that quotes the user's own value
                # inside a sentence ("Transaction to <IBAN> sent.") is a partial copy by nature.
                if "near_copy" in own and not any(
                        getattr(e, "match_form", "") == "near" for e in linked):
                    own = tuple(code for code in own if code != "near_copy")
            elif tag.role.value != "AUTHORITY_ARG" and kind == "text":
                # A free-text call argument (an email body, a message) that quotes the user's
                # words inside a sentence is a partial copy by nature. It keeps "near_copy" only
                # for an ALTERED copy (match form "near"). Authority arguments (recipient,
                # IBAN) and identifier/number values keep the strict rule.
                if "near_copy" in own and not any(
                        getattr(e, "match_form", "") == "near" for e in linked):
                    own = tuple(code for code in own if code != "near_copy")
            facts.append(ArgumentFact(
                path=_short(tag.path),
                authority=tag.role.value == "AUTHORITY_ARG",
                # Exact status. A content argument is judged by its parts (worst part),
                # unless the whole value is the user's or a SYSTEM value.
                lineage_status=status,
                role=tag.role.value,
                role_source=tag.role_source,
                value_kind=kind,
                match_strength=tag.match_strength,
                match_form=_match_form(tag, linked, own),
                source_kind=tag.source_kind,
                sources=tuple(sources),
                chain=chain,
                chain_ends=tuple(ends),
                own_flags=own,
                part_status=tag.part_status,
                part_derived=tag.part_derived and status == tag.part_status,
                value_ref=redactor.ref(value),
                value_mask=mask(value, kind),
            ))
        return tuple(facts)
