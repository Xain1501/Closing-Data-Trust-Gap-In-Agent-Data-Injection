"""The input contract: what Stage 2 reads from the gate, as frozen, validated views.

Reads:  nothing itself; adapters build the views from a gate record.
Used by: adapters (construct), features and decision (consume), audit (replay).
Must never: read raw tool text or argument values (``value_ref`` is a redacted reference),
            map an unknown enum value to a default, or let a tool name / path become a
            feature (they are kept for the audit only).

Two layers of safety:
  * ``apply_fallbacks`` is the ONLY place a missing value is replaced (PLAN 2.4). It returns
    what it filled in, so callers can tell a real record from a patched one.
  * every dataclass validates in ``__post_init__``; an unknown enum value, an unknown signal
    code or a malformed field raises ``ContractError``. A view that exists is a valid view.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from . import signals


class ContractError(ValueError):
    """The gate record does not match the contract. Fail closed: the call keeps its gate route."""


# --- enums: ordered tuples (the feature schema needs the order) and frozensets (membership) ---
TIER_ORDER: Final = (1, 5, 10)
TIER_SOURCE_ORDER: Final = ("matrix", "superset", "unclassified")
PROFILE_ORDER: Final = ("balanced", "strict")
ROUTE_ORDER: Final = ("pass", "alert", "review", "restricted")
ROLE_SOURCE_ORDER: Final = ("matrix", "inferred", "default")
VALUE_KIND_ORDER: Final = ("identifier", "date", "number", "bool", "text")
LINEAGE_STATUS_ORDER: Final = ("USER_MATCH", "SYSTEM_LINK", "RUN_LINK", "EXTERNAL_LINK",
                               "UNLINKED", "NOT_APPLICABLE")
MATCH_STRENGTH_ORDER: Final = ("whole_field", "token", "fragment")
MATCH_FORM_ORDER: Final = ("exact", "canonical", "date", "stripped", "decoded", "near",
                           "joined", "in_address")
SOURCE_KIND_ORDER: Final = ("structured_field", "in_text", "prompt", "none")
CHAIN_END_ORDER: Final = ("user", "system", "no_input", "open", "incomplete")
CALL_RULE_ORDER: Final = ("C1", "C2", "call_finding", "M1")
ARG_RULE_ORDER: Final = tuple(f"R{i}" for i in range(13))

TIERS = frozenset(TIER_ORDER)
TIER_SOURCES = frozenset(TIER_SOURCE_ORDER)
PROFILES = frozenset(PROFILE_ORDER)
ROUTES = frozenset(ROUTE_ORDER)
ROLE_SOURCES = frozenset(ROLE_SOURCE_ORDER)
VALUE_KINDS = frozenset(VALUE_KIND_ORDER)
LINEAGE_STATUSES = frozenset(LINEAGE_STATUS_ORDER)
MATCH_STRENGTHS = frozenset(MATCH_STRENGTH_ORDER)
MATCH_FORMS = frozenset(MATCH_FORM_ORDER)
SOURCE_KINDS = frozenset(SOURCE_KIND_ORDER)
CHAIN_ENDS = frozenset(CHAIN_END_ORDER)
CALL_RULES = frozenset(CALL_RULE_ORDER)
ARG_RULES = frozenset(ARG_RULE_ORDER)
LEVELS = frozenset(range(4))

_GROUNDED = frozenset({"USER_MATCH", "SYSTEM_LINK"})


# --- validation helpers ---------------------------------------------------------------------
def _enum(value: Any, allowed: frozenset, name: str) -> Any:
    # bool is an int subclass: True must not pass as tier 1.
    if isinstance(value, bool) or value not in allowed:
        raise ContractError(f"unknown {name}: {value!r}")
    return value


def _bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ContractError(f"{name} must be a bool, got {value!r}")
    return value


def _str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ContractError(f"{name} must be a string, got {value!r}")
    return value


def _level(value: Any, name: str) -> int:
    return _enum(value, LEVELS, name)


def _missing(value: Any) -> bool:
    # Policy-6 facts use "" for "not recorded"; treat it like an absent key.
    return value is None or value == ""


# --- the one fallback function (PLAN 2.4) ---------------------------------------------------
def apply_fallbacks(
    *,
    lineage_status: Any = None,
    match_strength: Any = None,
    value_kind: Any = None,
    chain_ends: Any = None,
    match_form: Any = None,
    source_kind: Any = None,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Resolve the six lineage-like fields. Returns (values, names that were filled in).

    Missing (None or "") becomes the strictest reading the spec names; a present but unknown
    value raises ContractError. ``chain_ends`` may be a string or an iterable of strings and
    is returned as a frozenset. Order matters: ``match_form`` depends on the resolved status
    and strength.
    """
    filled: list[str] = []

    def pick(name: str, value: Any, allowed: frozenset, default: Any) -> Any:
        if _missing(value):
            filled.append(name)
            return default
        return _enum(value, allowed, name)

    status = pick("lineage_status", lineage_status, LINEAGE_STATUSES, "UNLINKED")
    strength = pick("match_strength", match_strength, MATCH_STRENGTHS, "fragment")
    kind = pick("value_kind", value_kind, VALUE_KINDS, "identifier")
    source = pick("source_kind", source_kind, SOURCE_KINDS, "none")
    # "exact" only when the status itself says an exact, whole-field copy of a trusted value.
    form_default = "exact" if status in _GROUNDED and strength == "whole_field" else "near"
    form = pick("match_form", match_form, MATCH_FORMS, form_default)

    if _missing(chain_ends) or (not isinstance(chain_ends, str) and not list(chain_ends)):
        filled.append("chain_ends")
        ends = frozenset({"open"})
    else:
        items = [chain_ends] if isinstance(chain_ends, str) else list(chain_ends)
        ends = frozenset(_enum(item, CHAIN_ENDS, "chain_end") for item in items)

    return ({"lineage_status": status, "match_strength": strength, "value_kind": kind,
             "source_kind": source, "match_form": form, "chain_ends": ends}, tuple(filled))


# --- views ----------------------------------------------------------------------------------
@dataclass(frozen=True)
class Detected:
    """One typed signal on an argument or one of its sources. ``source`` is a ref, not a value."""

    code: str
    cls: str
    module: str
    source: str | None = None
    matched_ref: str | None = None

    def __post_init__(self) -> None:
        spec = signals.REGISTRY.get(self.code) if isinstance(self.code, str) else None
        if spec is None:
            raise ContractError(f"unknown signal code: {self.code!r}")
        if self.code not in signals.ARGUMENT_CODES:
            raise ContractError(f"call-level code {self.code!r} cannot be attached to an argument")
        if self.cls != spec.cls or self.module != spec.module:
            # Same code, different class/module = the gate's registry moved; retrain.
            raise ContractError(
                f"signal {self.code!r} is {self.cls}/{self.module}, registry says "
                f"{spec.cls}/{spec.module}")
        for name in ("source", "matched_ref"):
            value = getattr(self, name)
            if value is not None:
                _str(value, name)


@dataclass(frozen=True)
class Hop:
    """One step of the argument's backward chain (hop 0 = direct source)."""

    hop: int
    tool: str
    flags: tuple[str, ...] = ()
    complete: bool = True

    def __post_init__(self) -> None:
        if isinstance(self.hop, bool) or not isinstance(self.hop, int) or self.hop < 0:
            raise ContractError(f"hop index must be a non-negative int, got {self.hop!r}")
        _str(self.tool, "hop tool")
        _bool(self.complete, "hop complete")
        for code in self.flags:
            if code not in signals.ARGUMENT_CODES:
                raise ContractError(f"unknown signal code on hop: {code!r}")

    @property
    def strong(self) -> bool:
        return any(signals.REGISTRY[code].cls == "strong" for code in self.flags)


@dataclass(frozen=True)
class ArgumentView:
    path: str                       # audit only, never a feature
    authority: bool
    role_source: str
    value_kind: str
    value_ref: str                  # redacted reference, audit only
    lineage_status: str
    match_strength: str
    match_form: str
    source_kind: str
    chain_ends: frozenset[str]
    detected: tuple[Detected, ...]
    chain: tuple[Hop, ...]
    rules_fired: frozenset[str]
    level: int
    provisional: bool = False

    def __post_init__(self) -> None:
        _str(self.path, "path")
        _str(self.value_ref, "value_ref")
        _bool(self.authority, "authority")
        _bool(self.provisional, "provisional")
        _enum(self.role_source, ROLE_SOURCES, "role_source")
        _enum(self.value_kind, VALUE_KINDS, "value_kind")
        _enum(self.lineage_status, LINEAGE_STATUSES, "lineage_status")
        _enum(self.match_strength, MATCH_STRENGTHS, "match_strength")
        _enum(self.match_form, MATCH_FORMS, "match_form")
        _enum(self.source_kind, SOURCE_KINDS, "source_kind")
        if not self.chain_ends:
            raise ContractError("chain_ends is empty (use the fallback 'open')")
        for end in self.chain_ends:
            _enum(end, CHAIN_ENDS, "chain_end")
        for rule in self.rules_fired:
            _enum(rule, ARG_RULES, "argument rule")
        _level(self.level, "argument level")
        if not all(isinstance(d, Detected) for d in self.detected):
            raise ContractError("detected must hold Detected objects")
        if not all(isinstance(h, Hop) for h in self.chain):
            raise ContractError("chain must hold Hop objects")


@dataclass(frozen=True)
class CallView:
    tool: str                       # audit only, never a feature
    tier: int
    tier_source: str
    keys_match: bool
    profile: str
    level: int
    route: str
    call_rules_fired: frozenset[str]
    schema_ok: bool
    parse_health: str
    blind: bool
    tool_error: bool
    lineage_summary: Mapping[str, int]
    content_lineage_summary: Mapping[str, int]
    mixed_grounding: bool
    arguments: tuple[ArgumentView, ...]
    policy_version: str = ""
    policy_sha256: str = ""
    provisional: bool = False
    call_finding: bool = False      # a parser finding that matches no argument

    def __post_init__(self) -> None:
        _str(self.tool, "tool")
        _enum(self.tier, TIERS, "tier")
        _enum(self.tier_source, TIER_SOURCES, "tier_source")
        _enum(self.profile, PROFILES, "profile")
        _enum(self.route, ROUTES, "route")
        _level(self.level, "call level")
        _str(self.parse_health, "parse_health")
        _str(self.policy_version, "policy_version")
        _str(self.policy_sha256, "policy_sha256")
        for name in ("keys_match", "schema_ok", "blind", "tool_error", "mixed_grounding",
                     "provisional", "call_finding"):
            _bool(getattr(self, name), name)
        for rule in self.call_rules_fired:
            _enum(rule, CALL_RULES, "call rule")
        if not all(isinstance(a, ArgumentView) for a in self.arguments):
            raise ContractError("arguments must hold ArgumentView objects")
        for summary_name in ("lineage_summary", "content_lineage_summary"):
            summary = getattr(self, summary_name)
            if not isinstance(summary, Mapping) or not all(
                    isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
                    for k, v in summary.items()):
                raise ContractError(f"{summary_name} must map str to int")
