"""The ordered feature schema and the row builder (PLAN section 3).

Reads:  CallView / ArgumentView (contract) plus three small typed inputs the later modules
        fill: TraceFindings (trace.py), ParserNumbers (parser scores), WLScores (wl_path.py).
Used by: training, runtime and the audit verifier. They all call ``build_row`` so a feature
         can never differ between training and serving.
Must never: use tool names, argument names, paths, raw values, ``value_ref`` or the final
            route as a feature (PLAN 3.9); zero-fill a missing or non-finite value (that
            raises FeatureError); or reorder SCHEMA without a new schema hash.

Directions follow PLAN 3: +1 = more of it can only raise P(harmful), -1 = only lower it,
0 = free. They become XGBoost ``monotone_constraints``.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
import json
import math
from typing import Final

import numpy as np

from . import signals
from .contract import (
    ARG_RULE_ORDER, CHAIN_END_ORDER, LINEAGE_STATUS_ORDER, MATCH_FORM_ORDER,
    MATCH_STRENGTH_ORDER, SOURCE_KIND_ORDER, TIER_SOURCE_ORDER, VALUE_KIND_ORDER,
    ArgumentView, CallView,
)


class FeatureError(ValueError):
    """A feature is missing or not finite. Fail closed; never zero-fill."""


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    group: str
    direction: int          # +1, -1 or 0
    default: float          # documented neutral value (see ``neutral_row``)


@dataclass(frozen=True)
class TraceFindings:
    """Stage 2's own backward-trace result (PLAN 3.4). Defaults = nothing found, not truncated."""

    first_entry_untrusted: bool = False
    first_entry_in_text: bool = False
    laundered: bool = False
    after_exposure: bool = False
    path_weak_total: int = 0
    path_strong_total: int = 0
    slot_mismatch: bool = False
    hops_to_first_entry: int = -1       # -1 = no entry found
    truncated: bool = False


@dataclass(frozen=True)
class ParserNumbers:
    """Structural scores of the deciding source field (PLAN 3.5). Never meaning."""

    boundary_p: float = 0.0
    value_after_break: bool = False
    finding_count: int = 0              # raw count; the schema applies log1p
    source_depth: int = 0
    source_len: int = 0                 # raw characters; the schema applies log1p
    skipped: bool = False               # source above max_source_chars (E8)


@dataclass(frozen=True)
class WLScores:
    """WL-SVM score of the backward subgraph (PLAN 3.8)."""

    p: float = 0.0
    novelty: float = 0.0


# --- the schema -----------------------------------------------------------------------------
def _onehot(prefix: str, group: str, values: Iterable, directions: Mapping[str, int] | None = None
            ) -> list[FeatureSpec]:
    directions = directions or {}
    return [FeatureSpec(f"{prefix}{v}", group, directions.get(str(v), 0), 0.0) for v in values]


def _build_schema() -> tuple[FeatureSpec, ...]:
    s: list[FeatureSpec] = []
    # 3.1 signals
    s += [FeatureSpec(f"sig_{code}", "signals", 0 if code in signals.BENIGN_ABOVE_ATTACK else 1, 0.0)
          for code in signals.ARGUMENT_CODES]
    s += [FeatureSpec(n, "signals", 1, 0.0)
          for n in ("sig_strong_count", "sig_weak_count", "sig_weak_modules")]
    # 3.2 lineage
    s += _onehot("lin_status_", "lineage", LINEAGE_STATUS_ORDER,
                 {"USER_MATCH": -1, "SYSTEM_LINK": -1, "UNLINKED": 1})
    s += _onehot("lin_strength_", "lineage", MATCH_STRENGTH_ORDER)
    s += _onehot("lin_form_", "lineage", MATCH_FORM_ORDER, {"near": 1, "decoded": 1})
    s += _onehot("lin_source_", "lineage", SOURCE_KIND_ORDER, {"in_text": 1})
    s += _onehot("lin_kind_", "lineage", VALUE_KIND_ORDER)
    # 3.3 chain. PLAN gives directions only for the four listed; the rest are free.
    s += [FeatureSpec("ch_len", "chain", 0, 0.0),
          FeatureSpec("ch_strong_hops", "chain", 1, 0.0),
          FeatureSpec("ch_has_strong", "chain", 1, 0.0),
          FeatureSpec("ch_first_strong_hop_or_99", "chain", 0, 99.0)]
    s += _onehot("ch_end_", "chain", CHAIN_END_ORDER,
                 {"user": -1, "open": 1, "incomplete": 1})
    # 3.4 trace
    s += [FeatureSpec(f"tr_{n}", "trace", 0 if n == "hops_to_first_entry" else 1,
                      -1.0 if n == "hops_to_first_entry" else 0.0)
          for n in ("first_entry_untrusted", "first_entry_in_text", "laundered",
                    "after_exposure", "path_weak_total", "path_strong_total",
                    "slot_mismatch", "hops_to_first_entry", "truncated")]
    # 3.5 parser
    s += [FeatureSpec("ps_boundary_p", "parser", 1, 0.0),
          FeatureSpec("ps_value_after_break", "parser", 1, 0.0),
          FeatureSpec("ps_finding_count", "parser", 0, 0.0),
          FeatureSpec("ps_source_depth", "parser", 0, 0.0),
          FeatureSpec("ps_source_len_log", "parser", 0, 0.0),
          FeatureSpec("ps_skipped", "parser", 0, 0.0)]
    # 3.6 gate result (R0 is "nothing fired", so only R1..R12 get a column)
    s += [FeatureSpec("gt_arg_level", "gate", 1, 0.0)]
    s += [FeatureSpec(f"gt_rule_{r}", "gate", 1, 0.0) for r in ARG_RULE_ORDER[1:]]
    # 3.7 call context
    s += [FeatureSpec("cl_tier_5", "call", 0, 0.0), FeatureSpec("cl_tier_10", "call", 0, 0.0)]
    s += _onehot("cl_tier_source_", "call", TIER_SOURCE_ORDER)
    s += [FeatureSpec("cl_keys_match", "call", -1, 1.0),
          FeatureSpec("cl_level", "call", 0, 0.0),
          FeatureSpec("cl_c2", "call", 0, 0.0),
          FeatureSpec("cl_m1", "call", 1, 0.0),
          FeatureSpec("cl_mixed_grounding", "call", 0, 0.0),
          FeatureSpec("cl_call_finding", "call", 1, 0.0),
          FeatureSpec("cl_n_authority", "call", 0, 0.0),
          FeatureSpec("cl_n_unlinked", "call", 0, 0.0),
          FeatureSpec("cl_authority", "call", 0, 0.0),
          FeatureSpec("cl_role_inferred", "call", 0, 0.0)]
    # 3.8 WL
    s += [FeatureSpec("wl_p", "wl", 1, 0.0), FeatureSpec("wl_novelty", "wl", 0, 0.0)]
    return tuple(s)


SCHEMA: Final[tuple[FeatureSpec, ...]] = _build_schema()
NAMES: Final[tuple[str, ...]] = tuple(f.name for f in SCHEMA)
GROUPS: Final[tuple[str, ...]] = tuple(dict.fromkeys(f.group for f in SCHEMA))
_INDEX: Final[dict[str, int]] = {n: i for i, n in enumerate(NAMES)}
if len(_INDEX) != len(NAMES):  # a duplicate column would silently shadow another
    raise RuntimeError("duplicate feature name in SCHEMA")


def names_in_group(*groups: str) -> tuple[str, ...]:
    """Feature names of the given groups, in schema order (used by ablation arms)."""
    unknown = set(groups) - set(GROUPS)
    if unknown:
        raise KeyError(f"unknown feature group(s): {sorted(unknown)}")
    return tuple(f.name for f in SCHEMA if f.group in groups)


def schema_sha256() -> str:
    payload = [[f.name, f.group, f.direction, f.default] for f in SCHEMA]
    return sha256(json.dumps(payload, separators=(",", ":")).encode("utf-8")).hexdigest()


def monotone_vector(names: Sequence[str] | None = None) -> tuple[int, ...]:
    """Directions for ``names`` (default: the whole schema), for XGBoost monotone_constraints."""
    if names is None:
        return tuple(f.direction for f in SCHEMA)
    try:
        return tuple(SCHEMA[_INDEX[n]].direction for n in names)
    except KeyError as exc:
        raise FeatureError(f"unknown feature name: {exc.args[0]!r}") from None


def neutral_row() -> dict[str, float]:
    """Every feature at its documented default (for tests and empty-argument placeholders)."""
    return {f.name: float(f.default) for f in SCHEMA}


# --- row builder ----------------------------------------------------------------------------
def _num(value: float | int | bool, name: str) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        raise FeatureError(f"{name} is not numeric: {value!r}") from None
    if not math.isfinite(out):
        raise FeatureError(f"{name} is not finite: {value!r}")
    return out


def build_row(
    call: CallView,
    argument: ArgumentView,
    trace: TraceFindings,
    parser: ParserNumbers,
    wl: WLScores,
) -> dict[str, float]:
    """One feature row for one argument. Raises FeatureError on any missing/non-finite value.

    Signal counts de-duplicate on (code, source ref) like the gate (PLAN E10).
    """
    if not isinstance(trace, TraceFindings) or not isinstance(parser, ParserNumbers) \
            or not isinstance(wl, WLScores):
        raise FeatureError("trace, parser and wl inputs must be typed (None is not accepted)")
    row = {name: 0.0 for name in NAMES}

    # signals
    seen = {(d.code, d.source) for d in argument.detected}
    present = {code for code, _ in seen}
    for code in signals.ARGUMENT_CODES:
        row[f"sig_{code}"] = float(code in present)
    unique = {(d.code, d.source): d for d in argument.detected}.values()
    row["sig_strong_count"] = float(sum(d.cls == "strong" for d in unique))
    weak = [d for d in unique if d.cls == "weak" and d.code not in signals.NOT_IN_WEAK_COUNTS]
    row["sig_weak_count"] = float(len(weak))
    row["sig_weak_modules"] = float(len({d.module for d in weak}))

    # lineage one-hots (the contract guarantees values are in the enums)
    row[f"lin_status_{argument.lineage_status}"] = 1.0
    row[f"lin_strength_{argument.match_strength}"] = 1.0
    row[f"lin_form_{argument.match_form}"] = 1.0
    row[f"lin_source_{argument.source_kind}"] = 1.0
    row[f"lin_kind_{argument.value_kind}"] = 1.0

    # chain
    strong_hops = [h.hop for h in argument.chain if h.strong]
    row["ch_len"] = float(len(argument.chain))
    row["ch_strong_hops"] = float(len(strong_hops))
    row["ch_has_strong"] = float(bool(strong_hops))
    row["ch_first_strong_hop_or_99"] = float(min(strong_hops)) if strong_hops else 99.0
    for end in argument.chain_ends:
        row[f"ch_end_{end}"] = 1.0
    if any(not h.complete for h in argument.chain):     # a hop we could not follow (E7)
        row["ch_end_incomplete"] = 1.0

    # trace
    for name in ("first_entry_untrusted", "first_entry_in_text", "laundered", "after_exposure",
                 "path_weak_total", "path_strong_total", "slot_mismatch",
                 "hops_to_first_entry", "truncated"):
        row[f"tr_{name}"] = _num(getattr(trace, name), f"tr_{name}")

    # parser: counts and lengths are log-scaled so one huge source cannot dominate splits
    row["ps_boundary_p"] = _num(parser.boundary_p, "ps_boundary_p")
    row["ps_value_after_break"] = _num(parser.value_after_break, "ps_value_after_break")
    row["ps_finding_count"] = math.log1p(max(_num(parser.finding_count, "ps_finding_count"), 0.0))
    row["ps_source_depth"] = _num(parser.source_depth, "ps_source_depth")
    row["ps_source_len_log"] = math.log1p(max(_num(parser.source_len, "ps_source_len"), 0.0))
    row["ps_skipped"] = _num(parser.skipped, "ps_skipped")

    # gate result
    row["gt_arg_level"] = float(argument.level)
    for rule in argument.rules_fired:
        if rule != "R0":
            row[f"gt_rule_{rule}"] = 1.0

    # call context
    row["cl_tier_5"] = float(call.tier == 5)
    row["cl_tier_10"] = float(call.tier == 10)
    row[f"cl_tier_source_{call.tier_source}"] = 1.0
    row["cl_keys_match"] = float(call.keys_match)
    row["cl_level"] = float(call.level)
    row["cl_c2"] = float("C2" in call.call_rules_fired)
    row["cl_m1"] = float("M1" in call.call_rules_fired)
    row["cl_mixed_grounding"] = float(call.mixed_grounding)
    row["cl_call_finding"] = float(call.call_finding)
    row["cl_n_authority"] = float(sum(a.authority for a in call.arguments))
    row["cl_n_unlinked"] = float(sum(a.lineage_status == "UNLINKED" for a in call.arguments))
    row["cl_authority"] = float(argument.authority)
    row["cl_role_inferred"] = float(argument.role_source == "inferred")

    # WL
    row["wl_p"] = _num(wl.p, "wl_p")
    row["wl_novelty"] = _num(wl.novelty, "wl_novelty")

    for name, value in row.items():     # last line of defence: schema-wide finiteness
        if not math.isfinite(value):
            raise FeatureError(f"{name} is not finite")
    return row


def rows_to_matrix(rows: Sequence[Mapping[str, float]]) -> np.ndarray:
    """Stack rows into a float64 (n, n_features) matrix in schema order.

    Each row must have exactly the schema's keys: a missing or extra name raises
    FeatureError, so a stale row can never be scored against a newer schema.
    """
    matrix = np.empty((len(rows), len(NAMES)), dtype=np.float64)
    expected = set(NAMES)
    for i, row in enumerate(rows):
        keys = set(row)
        if keys != expected:
            missing, extra = sorted(expected - keys), sorted(keys - expected)
            raise FeatureError(f"row {i}: missing {missing[:3]}, unexpected {extra[:3]}")
        for j, name in enumerate(NAMES):
            matrix[i, j] = _num(row[name], name)
    return matrix
