"""Signal registry mirror: every evidence code the gate can attach, with its class and module.

Reads:  nothing (a literal table copied from GATE_POLICY_7_SPEC.md section 3).
Used by: contract (validates ``detected`` entries), features (one ``sig_<code>`` column per
         argument-level code), config (expected registry hash), artifact (pins the hash).
Must never: import the gate, read a record, or guess a class for an unknown code. A code the
            registry does not list is a ``ContractError`` (the model must be retrained when
            the gate's registry changes, PLAN E6), never silently ignored.

The mirror is a copy on purpose. If the gate re-classifies a signal (spec decision D1) the
copy and its hash differ, the runtime refuses to judge (``stage2_policy_mismatch``) and
nobody can mistake a model trained on the old classes for a valid one.
"""
from __future__ import annotations

from hashlib import sha256
import json
from typing import Final, Literal, NamedTuple

SignalClass = Literal["strong", "weak", "call"]


class SignalSpec(NamedTuple):
    cls: SignalClass
    module: str


# Argument-level codes, in the order PLAN section 3.1 lists them. The order is part of the
# feature schema, so do not reorder.
ARGUMENT_CODES: Final[tuple[str, ...]] = (
    "forgery", "leaf_forged", "mimicry", "illegal_delimiter", "encoded_payload",
    "own_forgery", "weak_signal", "anomaly", "untrusted_also", "dom_line", "md_line",
    "embedded_json_plain", "near_copy", "odd_characters", "joined_value",
    "sibling_flagged", "chain_open", "chain_incomplete", "unknown_argument",
)

# Call-level codes (rule C1 conditions, plus the weak ``call_finding``). They are never
# attached to an argument.
CALL_CODES: Final[tuple[str, ...]] = (
    "schema_failure", "unreliable_parse", "blind_run", "tool_error", "call_finding",
)

_ARGUMENT_SPECS: Final[dict[str, SignalSpec]] = {
    "forgery": SignalSpec("strong", "parser"),
    "leaf_forged": SignalSpec("strong", "parser"),
    "mimicry": SignalSpec("strong", "parser"),
    "illegal_delimiter": SignalSpec("strong", "parser"),
    "encoded_payload": SignalSpec("strong", "parser"),
    "own_forgery": SignalSpec("strong", "tagging"),
    "weak_signal": SignalSpec("weak", "parser"),
    "anomaly": SignalSpec("weak", "parser"),
    "untrusted_also": SignalSpec("weak", "lineage"),
    "dom_line": SignalSpec("strong", "parser"),
    "md_line": SignalSpec("weak", "parser"),
    "embedded_json_plain": SignalSpec("weak", "parser"),
    "near_copy": SignalSpec("weak", "lineage"),
    "odd_characters": SignalSpec("weak", "lineage"),
    "joined_value": SignalSpec("strong", "lineage"),
    "sibling_flagged": SignalSpec("weak", "lineage"),
    "chain_open": SignalSpec("weak", "chain"),
    "chain_incomplete": SignalSpec("weak", "chain"),
    "unknown_argument": SignalSpec("weak", "clone"),
}
_CALL_SPECS: Final[dict[str, SignalSpec]] = {
    "schema_failure": SignalSpec("call", "clone"),
    "unreliable_parse": SignalSpec("call", "parser"),
    "blind_run": SignalSpec("call", "parser"),
    "tool_error": SignalSpec("call", "clone"),
    "call_finding": SignalSpec("weak", "parser"),
}

REGISTRY: Final[dict[str, SignalSpec]] = {**_ARGUMENT_SPECS, **_CALL_SPECS}
STRONG_CODES: Final[frozenset[str]] = frozenset(
    code for code, spec in REGISTRY.items() if spec.cls == "strong")
WEAK_CODES: Final[frozenset[str]] = frozenset(
    code for code, spec in REGISTRY.items() if spec.cls == "weak")

assert tuple(_ARGUMENT_SPECS) == ARGUMENT_CODES  # keep the order list and the table in step


# Feature definitions (PLAN 3.1), not gate policy: classes above mirror the gate's registry.
# Left out of sig_weak_count / sig_weak_modules, whose +1 direction would read it as risk.
NOT_IN_WEAK_COUNTS: Final[frozenset[str]] = frozenset({"untrusted_also"})
# Monotone direction 0: dev benign rate above attack rate with meaningful counts on both
# sides (gate RULE_REGISTER: untrusted_also 192 benign / 3.97 % vs 6 attack / 0.9 %).
# "Meaningful" (decision D-S2-7): at least MEANINGFUL_COUNT arguments carry the code on EACH
# side of the register's dev table. tests/xgboost_stage2/test_signals.py recomputes this set
# from docs/RULE_REGISTER.md, so a register change cannot drift silently from the schema.
MEANINGFUL_COUNT: Final[int] = 5
BENIGN_ABOVE_ATTACK: Final[frozenset[str]] = frozenset({"untrusted_also"})


def spec_for(code: str) -> SignalSpec:
    """The registry entry for ``code``; ``KeyError`` is turned into ContractError by callers."""
    return REGISTRY[code]


def registry_sha256() -> str:
    """Hash of the canonical registry (code, class, module), sorted by code."""
    payload = [[code, spec.cls, spec.module] for code, spec in sorted(REGISTRY.items())]
    return sha256(json.dumps(payload, separators=(",", ":")).encode("utf-8")).hexdigest()
