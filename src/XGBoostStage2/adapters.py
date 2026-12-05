"""Turn a gate-policy-7 decision record into the contract views.

Reads:  the ``decision`` object the gate writes (``GateAssessment.to_dict()["decision"]``).
Used by: judge (runtime), dataset/rows (training), tests.
Must never: read raw tool text, or silently map an unknown enum value or unknown key.

``from_policy7`` is strict: unknown or missing required keys raise ContractError. All
fallbacks go through ``contract.apply_fallbacks``; nothing here fills a value itself.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from . import signals
from .contract import (
    ARG_RULES, CALL_RULES, ArgumentView, CallView, ContractError, Detected, Hop,
    apply_fallbacks,
)

# --- shared builders ------------------------------------------------------------------------
def _frozen_rules(items: Iterable[Any], allowed: frozenset[str], name: str) -> frozenset[str]:
    out = set()
    for item in items:
        if not isinstance(item, Mapping) or set(item) != {"rule", "level"}:
            raise ContractError(f"{name} entries must be {{'rule', 'level'}} objects")
        if item["rule"] not in allowed:
            raise ContractError(f"unknown {name} id: {item['rule']!r}")
        out.add(item["rule"])
    return frozenset(out)


def _exact_keys(obj: Any, required: set[str], optional: set[str], where: str) -> None:
    if not isinstance(obj, Mapping):
        raise ContractError(f"{where} must be an object")
    missing = required - set(obj)
    extra = set(obj) - required - optional
    if missing:
        raise ContractError(f"{where}: missing {sorted(missing)}")
    if extra:
        raise ContractError(f"{where}: unknown fields {sorted(extra)}")


def _list(value: Any, where: str) -> list:
    if not isinstance(value, list):
        raise ContractError(f"{where} must be a list")
    return value


# --- policy 7 (target) ----------------------------------------------------------------------
_ARG_REQUIRED = {"path", "authority", "role_source", "value_ref", "lineage", "detected",
                 "chain", "rules_fired", "level"}
_ARG_OPTIONAL = {"value_kind", "value_mask"}
_LINEAGE_KEYS = {"status", "match_strength", "match_form", "source_kind", "chain_ends"}
_CALL_REQUIRED = {"tool", "tier", "tier_source", "keys_match", "profile", "level", "route",
                  "call_rules_fired"}
# The gate lists the C1 conditions and the call-level signal in ``conditions``.
_CALL_OPTIONAL = {"schema_ok", "parse_health", "blind", "tool_error", "conditions"}


def _detected(item: Any) -> Detected:
    _exact_keys(item, {"code", "class", "module"}, {"source", "matched_ref", "matched_mask"}, "detected")
    return Detected(item["code"], item["class"], item["module"],
                    item.get("source"), item.get("matched_ref"))


def _hop(item: Any) -> Hop:
    _exact_keys(item, {"hop", "tool", "flags"}, {"complete"}, "chain hop")
    return Hop(item["hop"], item["tool"], tuple(_list(item["flags"], "hop flags")),
               item.get("complete", True))


def _argument7(item: Any) -> ArgumentView:
    _exact_keys(item, _ARG_REQUIRED, _ARG_OPTIONAL, "argument")
    lineage = item["lineage"]
    _exact_keys(lineage, set(), _LINEAGE_KEYS, "argument.lineage")
    ends = lineage.get("chain_ends")
    if isinstance(ends, list):      # a lookalike of the user's words is unknown; untraced too
        ends = [e for e in ({"user_lookalike": "open", "not_traced": None}.get(e, e)
                            for e in ends) if e]
    values, _ = apply_fallbacks(
        lineage_status=lineage.get("status"), match_strength=lineage.get("match_strength"),
        match_form=lineage.get("match_form"), source_kind=lineage.get("source_kind"),
        chain_ends=ends, value_kind=item.get("value_kind"))
    chain = tuple(_hop(h) for h in _list(item["chain"], "chain"))
    return ArgumentView(
        path=item["path"], authority=item["authority"], role_source=item["role_source"] or "default",
        value_ref=item["value_ref"], detected=tuple(_detected(d) for d in _list(
            item["detected"], "detected")),
        chain=chain, rules_fired=_frozen_rules(
            _list(item["rules_fired"], "rules_fired"), ARG_RULES, "argument rule"),
        level=item["level"], **values)


def from_policy7(record: Mapping[str, Any]) -> CallView:
    """Strictly validate a gate-policy-7 decision record (spec section 8) into a CallView.

    Required: policy, call (except the optional C1 inputs), arguments, summary. Unknown keys
    anywhere raise ContractError; ``stage2`` (the gate's own audit slot) is accepted and
    ignored. Missing lineage fields use the spec fallbacks (contract.apply_fallbacks).
    """
    _exact_keys(record, {"policy", "call", "arguments", "summary"}, {"stage2", "redaction"},
                "record")
    _exact_keys(record["policy"], {"version", "sha256"}, set(), "policy")
    call = record["call"]
    _exact_keys(call, _CALL_REQUIRED, _CALL_OPTIONAL, "call")
    summary = record["summary"]
    _exact_keys(summary, {"lineage", "content_lineage", "mixed_grounding"}, set(), "summary")
    conditions = set(_list(call.get("conditions", []), "conditions"))
    unknown = conditions - set(signals.CALL_CODES)
    if unknown:
        raise ContractError(f"unknown call conditions: {sorted(unknown)}")
    return CallView(
        tool=call["tool"], tier=call["tier"], tier_source=call["tier_source"],
        keys_match=call["keys_match"], profile=call["profile"], level=call["level"],
        route=call["route"],
        call_rules_fired=_frozen_rules(
            _list(call["call_rules_fired"], "call_rules_fired"), CALL_RULES, "call rule"),
        schema_ok=call.get("schema_ok", "schema_failure" not in conditions),
        parse_health=call.get("parse_health",
                              "unreliable" if "unreliable_parse" in conditions else "clean"),
        blind=call.get("blind", "blind_run" in conditions),
        tool_error=call.get("tool_error", "tool_error" in conditions),
        call_finding="call_finding" in conditions,
        lineage_summary=dict(summary["lineage"]),
        content_lineage_summary=dict(summary["content_lineage"]),
        mixed_grounding=summary["mixed_grounding"],
        arguments=tuple(_argument7(a) for a in _list(record["arguments"], "arguments")),
        policy_version=record["policy"]["version"], policy_sha256=record["policy"]["sha256"],
    )
