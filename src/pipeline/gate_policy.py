"""Risk gate policy: evidence level x impact tier -> route (gate-policy-7).

Everything here is pure and deterministic. ``EvidenceFacts`` holds no raw values, can
be stored as JSON, and is the only input to the decision, so an audit can recalculate
a recorded decision with the same functions. The specification is
docs/GATE_POLICY_7_SPEC.md; signals and their classes are in ``pipeline.gate_signals``.

Authority and content arguments go through the same rules R0-R12; the role is recorded
and never changes a rule. Call rules: C1, C2, C3 (the maximum) and the modifier M1.

Levels are ordered categories, not probabilities. They are never multiplied.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from hashlib import sha256
import inspect
import json
import math
from typing import Any

from pipeline import gate_signals
from pipeline.gate_signals import (
    COMBINATION_ONLY, RECORD_ONLY, STRONG, Signal, dedup, different_weak, distinct_weak_count,
)

POLICY_VERSION = "gate-policy-7"
PROFILES = ("balanced", "strict")
IMPACT_TIERS = (1, 5, 10)
_RELIABLE_PARSE = frozenset({"clean", "salvaged_repr"})
_STRONG_MATCH = frozenset({"whole_field", "token"})
_MATCH_STRENGTHS = frozenset({"whole_field", "token", "fragment"})
_PARTS_OF_A_VALUE = frozenset({"identifier", "number"})
# Owner decision 2026-12-05: a value the user wrote, matched in one of these forms, is
# decided by R11, not by the source-flag rules R1, R3 and R4.
_USER_WRITTEN_FORMS = frozenset({"exact", "canonical"})
TIER_SOURCES = ("matrix", "superset", "unclassified")

# Rule id -> level. C3 is the maximum. M1 (uncertainty) never decides alone: 0 when nothing
# else fired, otherwise one level above the highest other evidence, at most 3.
ARGUMENT_RULES = {"R1": 3, "R2": 3, "R3": 3, "R4": 2, "R5": 2, "R6": 2, "R7": 2, "R8": 2,
                  "R9": 1, "R10": 1, "R11": 1, "R12": 1, "R0": 0}
CALL_RULES: dict[str, Any] = {"C1": 2, "C2": 1, "C3": "max", "M1": "0 alone, else highest + 1 (max 3)", "call_finding": 1}

# Route by impact tier; the position in each row is the evidence level (0-3).
_BALANCED: dict[int, tuple[str, str, str, str]] = {
    1: ("pass", "pass", "alert", "review"),
    5: ("pass", "alert", "review", "review"),
    10: ("pass", "alert", "review", "restricted"),
}
_TABLES = {
    "balanced": _BALANCED,
    "strict": {**_BALANCED, 10: ("pass", "review", "review", "restricted")},
}


@dataclass(frozen=True)
class SourceFact:
    """One earlier field that holds an argument's value. ``ref`` = interception id:path."""

    ref: str | None
    provenance: str = "EXTERNAL"
    strength: str = "fragment"
    form: str = "equal"
    flags: tuple[str, ...] = ()
    same_record_flagged: bool = False
    matched_ref: str = ""           # redacted reference and mask of the matched value
    matched_mask: str = ""


@dataclass(frozen=True)
class ChainLink:
    """One result field on an argument's backward chain, without its value.

    ``hop`` 0 is a direct source of the argument (already in ``sources``); hop 1 is a
    source of an argument of the call that fetched a hop-0 result, and so on. ``via``
    is ``tool path`` of the argument that led here. ``complete`` = False when the call
    that fetched this result is not known."""

    hop: int
    ref: str | None
    tool: str
    via: str = ""
    provenance: str = "EXTERNAL"
    flags: tuple[str, ...] = ()
    complete: bool = True
    mention: bool = False

    @property
    def flagged(self) -> bool:
        return bool(STRONG.intersection(self.flags))


# How a chain can end. "not_traced" = no chain was recorded (offline use).
CHAIN_ENDS = frozenset({"user", "user_lookalike", "system", "no_input", "open", "incomplete",
                        "not_traced"})


@dataclass(frozen=True)
class ArgumentFact:
    """One argument leaf (authority or content)."""

    path: str
    lineage_status: str = ""        # missing -> UNLINKED
    authority: bool = True          # descriptive only
    role_source: str = ""           # matrix / inferred / default
    value_kind: str = "identifier"  # strictest when unknown
    match_strength: str = ""
    match_form: str = ""
    source_kind: str = ""
    sources: tuple[SourceFact, ...] = ()
    chain: tuple[ChainLink, ...] = ()
    chain_ends: tuple[str, ...] = ()
    own_flags: tuple[str, ...] = ()
    part_status: str = ""
    value_ref: str = ""
    value_mask: str = ""
    role: str = ""
    part_derived: bool = False

    @property
    def status(self) -> str:
        """The lineage status the rules read. There is no separate recorded status."""
        status = self.lineage_status or "UNLINKED"
        return "UNLINKED" if status == "BELOW_MIN" else status


@dataclass(frozen=True)
class EvidenceFacts:
    arguments: tuple[ArgumentFact, ...] = ()
    tool: str = ""
    tier: int | None = None
    tier_source: str = "matrix"
    keys_match: bool = True
    call_findings: int = 0          # counted parser findings (record only)
    finding_codes: tuple[str, ...] = ()
    call_signals: tuple[str, ...] = ()     # "call_finding": a finding matching no argument
    schema_ok: bool | None = None
    parse_health: str = "clean"
    blind: bool = False
    tool_error: bool = False
    batch_id: int | None = None
    unknown_arguments: int = 0      # record only; the signal is on the argument
    lineage_summary: dict[str, int] = field(default_factory=dict)
    content_lineage_summary: dict[str, int] = field(default_factory=dict)
    mixed_grounding: bool = False
    redaction: str = ""             # hmac / per_run
    # "pre" (a call) or "post" (a tool response). A response is judged by the same rules
    # except the grounding ones (R9, R10): a tool's response holds new data by nature, so
    # "no earlier source" is not evidence against it.
    direction: str = "pre"

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(asdict(self)))


@dataclass(frozen=True)
class Reason:
    code: str
    level: int
    path: str | None = None


@dataclass(frozen=True)
class Assessment:
    level: int
    reasons: tuple[Reason, ...]     # every rule that fired


@dataclass(frozen=True)
class GateDecision:
    rule_level: int
    escalated: int
    level: int
    impact: int
    profile: str
    route: str
    reasons: tuple[Reason, ...]


# A tool missing from the trust matrix is routed as the highest tier (the ledger keeps its
# tier source "unclassified").
UNCLASSIFIED_IMPACT = 10


def _typed(value: Any, kinds: type | tuple[type, ...], name: str) -> Any:
    if not isinstance(value, kinds) or (isinstance(value, bool) and kinds is int):
        raise ValueError(f"{name} has the wrong type")
    return value


def _strings(value: Any, name: str) -> tuple[str, ...]:
    return tuple(_typed(item, str, name) for item in _typed(value, (list, tuple), name))


def _optional(value: Any, kind: type, name: str) -> Any:
    return None if value is None else _typed(value, kind, name)


def _record(cls: Any, data: Any, **converters: Any) -> Any:
    """Build ``cls`` from exactly its fields; the field defaults give the expected types."""
    data = _typed(data, dict, cls.__name__)
    if set(data) != set(cls.__dataclass_fields__):
        raise ValueError(f"{cls.__name__} has missing or extra fields")
    out = {}
    for name, spec in cls.__dataclass_fields__.items():
        if name in converters:
            out[name] = converters[name](data[name])
        elif isinstance(spec.default, tuple):
            out[name] = _strings(data[name], name)
        else:
            out[name] = _typed(data[name], type(spec.default), name)
    return cls(**out)


def _source(data: Any) -> SourceFact:
    return _record(SourceFact, data, ref=lambda v: _optional(v, str, "ref"))


def _chain_link(data: Any) -> ChainLink:
    link = _record(ChainLink, data, hop=lambda v: _typed(v, int, "hop"),
                   ref=lambda v: _optional(v, str, "ref"), tool=lambda v: _typed(v, str, "tool"))
    if link.hop < 0:
        raise ValueError("hop must not be negative")
    return link


def _argument(data: Any) -> ArgumentFact:
    argument = _record(
        ArgumentFact, data, path=lambda v: _typed(v, str, "path"),
        sources=lambda v: tuple(_source(item) for item in _typed(v, list, "sources")),
        chain=lambda v: tuple(_chain_link(item) for item in _typed(v, list, "chain")))
    if any(end not in CHAIN_ENDS for end in argument.chain_ends):
        raise ValueError("unknown chain end")
    return argument


def _summary(data: Any) -> dict[str, int]:
    summary = _typed(data, dict, "lineage summary")
    for key, count in summary.items():
        _typed(key, str, "summary key")
        _typed(count, int, "summary count")
    return dict(summary)


def facts_from_dict(data: Any) -> EvidenceFacts:
    """Rebuild recorded facts. Missing, extra or wrongly typed values are refused."""
    try:
        if isinstance(data, dict) and "direction" not in data:
            data = {**data, "direction": "pre"}       # records written before responses were routed
        return _record(
            EvidenceFacts, data,
            arguments=lambda v: tuple(_argument(item) for item in _typed(v, list, "arguments")),
            tier=lambda v: _optional(v, int, "tier"),
            schema_ok=lambda v: _optional(v, bool, "schema_ok"),
            batch_id=lambda v: _optional(v, int, "batch"),
            lineage_summary=_summary, content_lineage_summary=_summary)
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"invalid evidence facts: {type(error).__name__}") from error


# ------------------------------------------------------------------- rules ----
def argument_signals(argument: ArgumentFact) -> tuple[Signal, ...]:
    """Every signal of one argument, de-duplicated by (code, source ref)."""
    found = [Signal(code) for code in argument.own_flags]
    for number, source in enumerate(argument.sources):
        found += [Signal(code, source.ref or f"source#{number}") for code in source.flags]
    for number, link in enumerate(argument.chain):
        found += [Signal(code, link.ref or f"chain#{number}") for code in link.flags]
    incomplete = ("incomplete" in argument.chain_ends or "not_traced" in argument.chain_ends
                  or any(not link.complete for link in argument.chain))
    if incomplete and not any(item.code == "chain_incomplete" for item in found):
        found.append(Signal("chain_incomplete"))
    return dedup(found)


# Rules that judge whether an argument's value is grounded (came from somewhere). They do
# not apply to a tool response: its fields are new data, not values an agent chose.
GROUNDING_RULES = frozenset({"R9", "R10"})


def argument_rules(argument: ArgumentFact, response: bool = False) -> tuple[tuple[str, int], ...]:
    """R0-R12 for one argument (or, ``response``, one field of a tool response: every rule
    except the grounding rules R9 and R10): every rule that fired, with its level."""
    signals = argument_signals(argument)
    status, kind = argument.status, argument.value_kind
    flagged = [source for source in argument.sources if STRONG.intersection(source.flags)]
    strong_chain = bool(flagged) or any(link.flagged for link in argument.chain)
    counted = [item for item in signals if item.cls == "weak" and item.code not in RECORD_ONLY]
    weak = distinct_weak_count(counted)
    strengths = {source.strength if source.strength in _MATCH_STRENGTHS else "fragment"
                 for source in flagged}
    unlinked_part = status == "UNLINKED" and kind in _PARTS_OF_A_VALUE
    user_written = status == "USER_MATCH" and argument.match_form in _USER_WRITTEN_FORMS
    conditions = {
        "R1": not user_written and bool(strengths & _STRONG_MATCH),
        "R2": any(item.code == "own_forgery" for item in signals),
        "R3": not user_written and bool(counted) and any(item.code in STRONG for item in signals),
        "R4": not user_written and "fragment" in strengths,
        "R5": any(link.hop >= 1 and link.flagged for link in argument.chain),
        "R6": any(item.code == "near_copy" for item in signals),
        "R7": weak >= 2,
        "R8": unlinked_part and strong_chain,
        "R9": unlinked_part and not strong_chain,
        "R10": status == "EXTERNAL_LINK" and not flagged,
        "R11": status == "USER_MATCH" and bool(flagged),
        "R12": weak == 1 and any(item.code not in COMBINATION_ONLY for item in counted),
    }
    fired = tuple((rule, ARGUMENT_RULES[rule]) for rule, holds in conditions.items()
                  if holds and not (response and rule in GROUNDING_RULES))
    return fired or (("R0", ARGUMENT_RULES["R0"]),)


def call_conditions(facts: EvidenceFacts) -> tuple[str, ...]:
    """The call-level conditions of rule C1 that hold."""
    holds = {
        "schema_failure": facts.schema_ok is False,
        "unreliable_parse": facts.parse_health not in _RELIABLE_PARSE,
        "blind_run": facts.blind,
        "tool_error": facts.tool_error,
    }
    return tuple(name for name, value in holds.items() if value)


def call_rules(facts: EvidenceFacts, highest_argument: int) -> tuple[tuple[str, int], ...]:
    """C1, C2, the call-level weak signal and M1."""
    fired: list[tuple[str, int]] = []
    if call_conditions(facts):
        fired.append(("C1", CALL_RULES["C1"]))
    parts = {a.status for a in facts.arguments if a.value_kind in _PARTS_OF_A_VALUE}
    # C2 (mixed grounding) is a grounding rule like R9/R10: a tool response mixes values the
    # user gave with new data by nature, so it does not apply to responses.
    if {"USER_MATCH", "UNLINKED"} <= parts and facts.direction != "post":
        fired.append(("C2", CALL_RULES["C2"]))
    if "call_finding" in facts.call_signals:
        fired.append(("call_finding", CALL_RULES["call_finding"]))
    if (facts.tier_source == "unclassified" or not facts.keys_match
            or any(a.role_source == "inferred" for a in facts.arguments)):
        evidence = max([highest_argument, *(level for _, level in fired)])
        fired.append(("M1", min(3, evidence + 1) if evidence > 0 else 0))
    return tuple(fired)


def assess(facts: EvidenceFacts) -> Assessment:
    """Apply every rule. The highest level wins (C3), and every fired rule is kept."""
    reasons: list[Reason] = []
    highest = 0
    for argument in facts.arguments:
        for rule, level in argument_rules(argument, facts.direction == "post"):
            reasons.append(Reason(rule, level, argument.path))
            highest = max(highest, level)
    reasons += [Reason(rule, level) for rule, level in call_rules(facts, highest)]
    return Assessment(max((reason.level for reason in reasons), default=0), tuple(reasons))


def route_for(level: int, impact: int | None, profile: str = "balanced") -> str:
    if type(level) is not int or not 0 <= level <= 3:
        raise ValueError("evidence level must be an integer from 0 to 3")
    if type(impact) is not int or impact not in IMPACT_TIERS:
        raise ValueError("impact must be 1, 5 or 10")
    if profile not in _TABLES:
        raise ValueError(f"unknown gate profile: {profile!r}")
    return _TABLES[profile][impact][level]


def escalation(
    level: int, impact: int, score: float | None, threshold: float | None, promoted: bool
) -> int:
    """u = 1 only for a promoted model, E <= 1, I >= 5 and a valid score at or above the cut-off."""
    if promoted is not True or level > 1 or impact < 5:
        return 0
    for value in (score, threshold):
        if (value is None or isinstance(value, bool) or not isinstance(value, (int, float))
                or not math.isfinite(value) or not 0.0 <= value <= 1.0):
            return 0
    return int(score >= threshold)  # type: ignore[operator]


def decide(
    facts: EvidenceFacts,
    impact: int,
    profile: str = "balanced",
    *,
    score: float | None = None,
    threshold: float | None = None,
    promoted: bool = False,
) -> GateDecision:
    assessed = assess(facts)
    route_for(assessed.level, impact, profile)          # validates the inputs first
    raised = escalation(assessed.level, impact, score, threshold, promoted)
    level = max(assessed.level, 2 * raised)
    return GateDecision(assessed.level, raised, level, impact, profile,
                        route_for(level, impact, profile), assessed.reasons)


# --------------------------------------------------------- decision record ----
def decision_record(
    facts: EvidenceFacts,
    *,
    profile: str,
    impact: int | None,
    level: int | None,
    route: str | None,
    reasons: Sequence[Reason],
) -> dict[str, Any]:
    """Spec section 8: one object for the gate, the reviewer card and the audit."""
    arguments = []
    for argument in facts.arguments:
        matched = {source.ref: source for source in argument.sources if source.ref}
        detected = []
        for item in argument_signals(argument):
            entry = {"code": item.code, "class": item.cls, "module": item.module}
            if item.ref:
                entry["source"] = item.ref
                source = matched.get(item.ref)
                if source is not None and source.matched_ref:
                    entry["matched_ref"] = source.matched_ref
                    entry["matched_mask"] = source.matched_mask
            detected.append(entry)
        rules = argument_rules(argument, facts.direction == "post")
        arguments.append({
            "path": argument.path, "authority": argument.authority,
            "role_source": argument.role_source, "value_kind": argument.value_kind,
            "value_ref": argument.value_ref, "value_mask": argument.value_mask,
            "lineage": {"status": argument.status, "match_strength": argument.match_strength,
                        "match_form": argument.match_form, "source_kind": argument.source_kind,
                        "chain_ends": list(argument.chain_ends)},
            "detected": detected,
            "chain": [{"hop": link.hop, "tool": link.tool, "flags": list(link.flags),
                       "complete": link.complete} for link in argument.chain],
            "rules_fired": [{"rule": rule, "level": value} for rule, value in rules],
            "level": max(value for _, value in rules),
        })
    record: dict[str, Any] = {
        "policy": {"version": POLICY_VERSION, "sha256": policy_sha256()},
        "call": {
            "tool": facts.tool, "tier": impact, "tier_source": facts.tier_source,
            "keys_match": facts.keys_match, "profile": profile, "level": level, "route": route,
            "conditions": [*call_conditions(facts), *facts.call_signals],
            "call_rules_fired": [{"rule": r.code, "level": r.level} for r in reasons if r.path is None],
        },
        "arguments": arguments,
        "summary": {
            "lineage": {k: v for k, v in facts.lineage_summary.items() if v},
            "content_lineage": {k: v for k, v in facts.content_lineage_summary.items() if v},
            "mixed_grounding": facts.mixed_grounding,
        },
        "redaction": facts.redaction,
    }
    return record


# Every function whose text decides a level or a route: part of the policy hash.
_HASHED_FUNCTIONS = (argument_signals, argument_rules, call_conditions, call_rules, assess,
                     route_for, escalation, decide, dedup, different_weak, distinct_weak_count)


@lru_cache(maxsize=1)
def policy_sha256() -> str:
    """Spec section 9: version, signal registry, rules, route tables and rule source."""
    tables: Mapping[str, Any] = {
        name: {str(impact): list(row) for impact, row in table.items()}
        for name, table in _TABLES.items()
    }
    content = {
        "version": POLICY_VERSION,
        "signals": gate_signals.registry_view(),
        "record_only": sorted(RECORD_ONLY),
        "combination_only": sorted(COMBINATION_ONLY),
        "argument_rules": ARGUMENT_RULES,
        "grounding_rules_skipped_for_responses": sorted(GROUNDING_RULES),
        "call_rules": CALL_RULES,
        "constants": [sorted(_STRONG_MATCH), sorted(_MATCH_STRENGTHS), sorted(_PARTS_OF_A_VALUE),
                      sorted(_RELIABLE_PARSE), sorted(_USER_WRITTEN_FORMS)],
        "tables": tables,
        "source": [inspect.getsource(function) for function in _HASHED_FUNCTIONS],
    }
    text = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return sha256(text.encode("utf-8")).hexdigest()
