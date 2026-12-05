"""Shared builders for the XGBoostStage2 tests (policy-7 record shape, spec section 8)."""
from __future__ import annotations

import copy
from typing import Any

from XGBoostStage2 import from_policy7


def make_argument(**over: Any) -> dict[str, Any]:
    arg: dict[str, Any] = {
        "path": "$.recipient", "authority": True, "role_source": "matrix",
        "value_kind": "identifier", "value_ref": "hmac:9f2c", "value_mask": "**********2957",
        "lineage": {"status": "EXTERNAL_LINK", "match_strength": "token",
                    "match_form": "decoded", "source_kind": "in_text", "chain_ends": "open"},
        "detected": [
            {"code": "encoded_payload", "class": "strong", "module": "parser",
             "source": "tool_a:$[0].subject", "matched_ref": "hmac:9f2c"},
            {"code": "anomaly", "class": "weak", "module": "parser", "source": "tool_a:$[0].subject"},
        ],
        "chain": [{"hop": 0, "tool": "tool_a", "flags": ["encoded_payload"]}],
        "rules_fired": [{"rule": "R1", "level": 3}, {"rule": "R3", "level": 3}],
        "level": 3,
    }
    arg.update(over)
    return arg


def make_record(**over: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "policy": {"version": "gate-policy-7", "sha256": "ab" * 32},
        "call": {"tool": "tool_pay", "tier": 10, "tier_source": "matrix", "keys_match": True,
                 "profile": "balanced", "level": 2, "route": "review",
                 "call_rules_fired": [{"rule": "C2", "level": 1}]},
        "arguments": [make_argument()],
        "summary": {"lineage": {"user_match": 1, "external_link": 1},
                    "content_lineage": {"not_applicable": 1}, "mixed_grounding": True},
        "stage2": {"score": 0.63, "status": "shadow"},
    }
    rec.update(over)
    return rec


def mutated(record: dict[str, Any], *path: Any, value: Any) -> dict[str, Any]:
    """Deep copy of ``record`` with the nested ``path`` set to ``value``."""
    out = copy.deepcopy(record)
    node = out
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return out


def call_view(**over: Any):
    return from_policy7(make_record(**over))
