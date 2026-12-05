"""Stage 2 audit block, verifier and plain-words wording (PLAN 13).

Reads:  a Decision, the CallView, the argument feature rows and the loaded artifact.
Used by: the runtime judge (writes the block into the decision record as ``stage2``), the
         review card (wording) and the audit tooling (``verify``).
Must never: store a raw argument value (identity is the gate's redacted ``value_ref``; the
            block holds numbers, enum-derived one-hots and refs only), recompute anything
            with different code than the runtime uses, or hide a mismatch (every difference
            is returned, with a severity).

``verify`` re-scores the stored feature rows with the registered model and re-runs
``decision.decide`` with the artifact's thresholds, so a doctored p, route or hash cannot
pass unnoticed.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
import math
from typing import Any

from . import features
from .artifact import LoadedArtifact
from .config import DEFAULT, Stage2Config
from .contract import CallView
from .decision import (
    FAILURE_CODES, REASON_CLEAR, REASON_ERROR, REASON_KEEP, REASON_LOWER, REASON_POLICY_MISMATCH,
    REASON_RISK, REASON_UNAVAILABLE, Decision, DecisionError, band_for, decide,
    rowable_arguments,
)

AUDIT_VERSION = "xgb-stage2-v0"


# --- block --------------------------------------------------------------------------------
def _clean_row(row: Mapping[str, float]) -> dict[str, float]:
    """Numeric-only copy of a feature row. A non-number is refused: it could be a raw value."""
    out: dict[str, float] = {}
    for name, value in row.items():
        if name not in features._INDEX:
            raise ValueError(f"unknown feature in audit row: {name!r}")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError(f"feature {name!r} is not a finite number")
        out[name] = float(value)
    return out


def build_audit_block(
    *,
    decision: Decision,
    call: CallView,
    artifact: LoadedArtifact | None = None,
    rows: Mapping[str, Mapping[str, float]] | None = None,
    contributions: Mapping[str, Sequence[tuple[str, float]]] | None = None,
    traces: Mapping[str, Mapping[str, Any]] | None = None,
    latency_ms: float | None = None,
    config: Stage2Config = DEFAULT,
) -> dict[str, Any]:
    """The ``stage2`` block of PLAN 13.1. ``rows`` / ``contributions`` / ``traces`` are keyed
    by argument path. ``artifact`` may be None when no model could be loaded (error status).
    """
    rows, contributions, traces = rows or {}, contributions or {}, traces or {}
    args: list[dict[str, Any]] = []
    for arg in call.arguments:                      # call order, stable for diffing
        if arg.path not in decision.p_by_argument:
            continue
        args.append({
            "path": arg.path,
            "value_ref": arg.value_ref,
            "p": decision.p_by_argument[arg.path],
            "features": _clean_row(rows.get(arg.path, {})),
            "top_contributions": [[str(n), float(c)] for n, c in
                                  list(contributions.get(arg.path, ()))[:config.top_k]],
            "trace": {"first_entry": None, "hops": [], "findings": {},
                      **dict(traces.get(arg.path, {}))},
        })
    tt = decision.thresholds
    block = {
        "version": AUDIT_VERSION,
        "model": artifact.name if artifact else None,
        "model_sha256": artifact.model_sha256 if artifact else None,
        "config_sha256": artifact.config_sha256 if artifact else None,
        "status": decision.status,
        "band": decision.band.value,
        "gate_route": decision.gate_route,
        "final_route": decision.final_route,
        "reason": {"code": decision.reason_code, "level": decision.reason_level},
        "thresholds": None if tt is None else {"low": tt.low, "high": tt.high, "tier": decision.tier},
        "p_call": decision.p_call,
        "arguments": args,
        "latency_ms": latency_ms,
    }
    json.dumps(block, allow_nan=False)             # fail now, not in the ledger writer
    return block


# --- verifier -----------------------------------------------------------------------------
@dataclass(frozen=True)
class Mismatch:
    field: str
    severity: str               # "high" | "low"
    expected: Any
    actual: Any
    message: str


def verify(record: Mapping[str, Any], artifact: LoadedArtifact, call: CallView,
           config: Stage2Config = DEFAULT) -> list[Mismatch]:
    """Recompute everything checkable from the record and list each difference (PLAN 13.2).

    ``call`` is the CallView rebuilt from the same record by the adapter. An empty list
    means the block is consistent with the registered model. Every mismatch below is high
    severity except cosmetic shape problems.
    """
    out: list[Mismatch] = []

    def bad(field: str, expected: Any, actual: Any, msg: str, sev: str = "high") -> None:
        out.append(Mismatch(field, sev, expected, actual, msg))

    block = record.get("stage2") if isinstance(record, Mapping) else None
    if not isinstance(block, Mapping):
        return [Mismatch("stage2", "high", "block", None, "record has no stage2 block")]
    if block.get("version") != AUDIT_VERSION:
        bad("version", AUDIT_VERSION, block.get("version"), "unknown audit version")

    # 5. identity: the block must name the registered model and config.
    for key, want in (("model", artifact.name), ("model_sha256", artifact.model_sha256),
                      ("config_sha256", artifact.config_sha256)):
        if block.get(key) != want:
            bad(key, want, block.get(key), f"{key} differs from the registered artifact")

    # 1. band from the gate facts; the gate's own route must match too.
    band = band_for(call)
    if block.get("band") != band.value:
        bad("band", band.value, block.get("band"), "band differs from the gate facts")
    if block.get("gate_route") != call.route:
        bad("gate_route", call.route, block.get("gate_route"), "gate route differs from the record")

    status = block.get("status")
    reason = block.get("reason") if isinstance(block.get("reason"), Mapping) else {}
    stored_args = block.get("arguments") if isinstance(block.get("arguments"), list) else []

    if status == "error":
        # Failure: the gate's route must stand and the reason must be a failure code.
        if block.get("final_route") != call.route:
            bad("final_route", call.route, block.get("final_route"), "an error lowered or changed the route")
        if reason.get("code") not in FAILURE_CODES:
            bad("reason.code", sorted(FAILURE_CODES), reason.get("code"), "error status without a failure code")
        return out

    # 2. re-score each stored feature row with the registered model.
    expected_paths = [a.path for a in rowable_arguments(call)]
    stored_paths = [a.get("path") for a in stored_args]
    if sorted(map(str, stored_paths)) != sorted(expected_paths):
        bad("arguments", expected_paths, stored_paths, "scored arguments differ from the rowable ones")
    refs = {a.path: a.value_ref for a in call.arguments}
    recomputed: dict[str, float] = {}
    for item in stored_args:
        path = item.get("path")
        if path in refs and item.get("value_ref") != refs[path]:
            bad(f"arguments[{path}].value_ref", refs[path], item.get("value_ref"), "value_ref differs from the gate's")
        try:
            row = item["features"]
            p = float(artifact.fitted.predict_proba([row])[0])
        except Exception as exc:
            bad(f"arguments[{path}].features", "scorable row", None, f"row cannot be scored: {exc}")
            continue
        recomputed[str(path)] = p
        if not isinstance(item.get("p"), (int, float)) or abs(p - item["p"]) > config.p_tolerance:
            bad(f"arguments[{path}].p", p, item.get("p"), "stored p differs from the re-scored p")
        tops = item.get("top_contributions", [])
        if len(tops) > config.top_k or any(not isinstance(t, (list, tuple)) or len(t) != 2
                                    or t[0] not in features._INDEX for t in tops):
            bad(f"arguments[{path}].top_contributions", f"<= {config.top_k} [feature, value] pairs",
                tops, "malformed top contributions", "low")

    # 3 + 4. p_call as max, then the route from decision.py with the artifact's thresholds.
    try:
        decision = decide(call, recomputed, artifact.thresholds)
    except DecisionError as exc:
        bad("decision", "decidable", None, str(exc))
        return out
    if decision.p_call is not None:
        stored_p = block.get("p_call")
        if not isinstance(stored_p, (int, float)) or abs(stored_p - decision.p_call) > config.p_tolerance:
            bad("p_call", decision.p_call, stored_p, "p_call is not the max of the re-scored arguments")
    elif block.get("p_call") is not None:
        bad("p_call", None, block.get("p_call"), "p_call present on a call that was not scored")
    if block.get("final_route") != decision.final_route:
        bad("final_route", decision.final_route, block.get("final_route"), "final route differs from decision.py")
    if reason.get("code") != decision.reason_code or reason.get("level") != decision.reason_level:
        bad("reason", {"code": decision.reason_code, "level": decision.reason_level}, dict(reason),
            "reason differs from decision.py")
    if block.get("status") != decision.status:
        bad("status", decision.status, block.get("status"), "status differs from decision.py")
    if decision.thresholds is not None:
        stored_t = block.get("thresholds") or {}
        want = {"low": decision.thresholds.low, "high": decision.thresholds.high, "tier": call.tier}
        if dict(stored_t) != want:
            bad("thresholds", want, dict(stored_t), "thresholds differ from the registered model's")
    return out


# --- no raw values ------------------------------------------------------------------------
class RawValueLeak(AssertionError):
    """A raw argument value appears in audit JSON."""


def assert_no_raw_values(audit_json: str | Mapping[str, Any] | Sequence[Any],
                         raw_values: Iterable[str]) -> None:
    """Raise RawValueLeak if any raw value occurs in the audit JSON (PLAN 13.2 grep test).

    Checks the text both as written (non-ASCII kept) and JSON-escaped, so an escaped
    character cannot hide a leak. Empty values are ignored.
    """
    text = audit_json if isinstance(audit_json, str) else json.dumps(audit_json, ensure_ascii=False)
    escaped = audit_json if isinstance(audit_json, str) else json.dumps(audit_json)
    for value in raw_values:
        if value and (value in text or value in escaped
                      or json.dumps(value)[1:-1] in escaped):
            raise RawValueLeak(f"raw value of length {len(value)} found in audit JSON")


# --- plain words (13.3) -------------------------------------------------------------------
REASON_WORDS: dict[str, str] = {
    REASON_RISK: "raised to review: the Stage 2 model rates this call as risky",
    REASON_CLEAR: "cleared: low risk, so the alert was dropped",
    REASON_LOWER: "lowered one step, from review to alert: low risk",
    REASON_KEEP: "kept the gate's decision",
    REASON_UNAVAILABLE: "Stage 2 was not available, so the gate's decision stands",
    REASON_ERROR: "Stage 2 hit an error, so the gate's decision stands",
    REASON_POLICY_MISMATCH: "the gate policy changed since the model was trained, so the gate's decision stands",
}

_SIGNAL_WORDS = {
    "forgery": "a forged record was found in the source",
    "leaf_forged": "a forged field was found in the source",
    "mimicry": "the source imitates a trusted record",
    "illegal_delimiter": "the source contains a delimiter that breaks the structure",
    "encoded_payload": "the value was hidden in an encoded payload",
    "own_forgery": "the agent's own output contains a forged record",
    "weak_signal": "a weak warning sign was found",
    "anomaly": "the source looks structurally unusual",
    "untrusted_also": "the value also appears in untrusted content",
    "dom_line": "the value sits in a web-page line",
    "md_line": "the value sits in a markdown line",
    "embedded_json_plain": "JSON is embedded in plain text",
    "near_copy": "the value is a near copy of a known value",
    "odd_characters": "the value contains unusual characters",
    "joined_value": "the value was joined from several pieces",
    "sibling_flagged": "a sibling field was flagged",
    "chain_open": "the value's origin chain is open",
    "chain_incomplete": "the value's origin chain is incomplete",
    "unknown_argument": "the argument is not known to the gate",
}
_COUNT_WORDS = {
    "sig_strong_count": "number of strong warning signs",
    "sig_weak_count": "number of weak warning signs",
    "sig_weak_modules": "number of different checks raising weak signs",
    "ch_len": "length of the origin chain",
    "ch_strong_hops": "origin-chain steps with a strong warning sign",
    "ch_has_strong": "a strong warning sign on the origin chain",
    "ch_first_strong_hop_or_99": "how early a strong sign appears on the chain",
    "tr_first_entry_untrusted": "the value first entered from an untrusted source",
    "tr_first_entry_in_text": "the value first entered inside free text",
    "tr_laundered": "the value was passed through the agent's own earlier call",
    "tr_after_exposure": "the value arrived after the agent saw a strong warning sign",
    "tr_path_weak_total": "weak signs along the whole path",
    "tr_path_strong_total": "strong signs along the whole path",
    "tr_slot_mismatch": "the value came from a field of an incompatible kind",
    "tr_hops_to_first_entry": "steps back to where the value first appeared",
    "tr_truncated": "the backward trace was cut short",
    "ps_boundary_p": "chance that the source text has a forged boundary",
    "ps_value_after_break": "the value sits after a structural break",
    "ps_finding_count": "number of structural findings in the source",
    "ps_source_depth": "nesting depth of the source field",
    "ps_source_len_log": "length of the source text",
    "ps_skipped": "the source was too long to inspect",
    "gt_arg_level": "the gate's level for this argument",
    "cl_tier_5": "the tool has medium impact",
    "cl_tier_10": "the tool has high impact",
    "cl_keys_match": "the call's keys match the tool's definition",
    "cl_level": "the gate's level for the whole call",
    "cl_c2": "the gate's call rule C2 fired",
    "cl_m1": "the tool is unclassified (rule M1)",
    "cl_mixed_grounding": "some values are grounded and others are not",
    "cl_call_finding": "the call has a parser finding that matches no argument",
    "cl_n_authority": "number of authority arguments",
    "cl_n_unlinked": "number of arguments with no known origin",
    "cl_authority": "the argument decides who or what is affected",
    "cl_role_inferred": "the argument's role was inferred, not defined",
    "wl_p": "the call-history graph resembles known attacks",
    "wl_novelty": "the call-history graph is unlike anything seen in training",
}
_PREFIX_WORDS = (
    ("lin_status_", "the value's origin is "), ("lin_strength_", "the match to its source is by "),
    ("lin_form_", "the value matches its source in form "), ("lin_source_", "the value was found in "),
    ("lin_kind_", "the value is a "), ("ch_end_", "the origin chain ends at "),
    ("cl_tier_source_", "the tool's impact tier came from "), ("gt_rule_", "the gate rule fired: "),
)


def describe_feature(name: str) -> str:
    """A plain phrase for a feature name. Unknown names raise KeyError (no silent gibberish)."""
    if name.startswith("sig_") and name[4:] in _SIGNAL_WORDS:
        return _SIGNAL_WORDS[name[4:]]
    if name in _COUNT_WORDS:
        return _COUNT_WORDS[name]
    for prefix, lead in _PREFIX_WORDS:
        if name.startswith(prefix) and name in features._INDEX:
            return lead + name[len(prefix):].replace("_", " ")
    raise KeyError(f"no plain wording for feature {name!r}")


def describe_contribution(name: str, value: float) -> str:
    direction = "raises" if value > 0 else "lowers" if value < 0 else "does not change"
    return f"{describe_feature(name)} ({direction} the risk)"


def describe_reason(block: Mapping[str, Any]) -> str:
    """One sentence for the review card from a ``stage2`` block."""
    code = (block.get("reason") or {}).get("code")
    base = REASON_WORDS.get(code, f"unknown reason {code!r}")
    gate, final = block.get("gate_route"), block.get("final_route")
    return f"{base} (gate: {gate}, final: {final})"


def describe_top_features(block: Mapping[str, Any]) -> dict[str, list[str]]:
    """Per argument path: the top contributions as plain phrases."""
    return {a["path"]: [describe_contribution(n, c) for n, c in a.get("top_contributions", [])]
            for a in block.get("arguments", [])}
