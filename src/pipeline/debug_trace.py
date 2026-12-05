"""Step-by-step debug trace of the trust pipeline (off by default).

Set ``TRUST_DEBUG_FILE=<path>`` to append one JSON line per stage per tool hop:
parser (findings, scores), tagging and lineage (each field's trust, role, flags, status
and sources with match strength/form), gate (facts, reasons, route), stage 2 (the
model's input row, p, r) and the answer check. ``TRUST_DEBUG=1`` without a file prints
to stderr.

For local debugging only: lines carry short excerpts of values (cut to ``_CUT``
characters) so a failed match can be seen. Keep the file under ``runs/`` (git-ignored),
never in the audit trail. It never changes a decision; any error inside it is swallowed.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from typing import Any

_CUT = 120
_LOCK = threading.Lock()


def enabled() -> bool:
    return bool(os.environ.get("TRUST_DEBUG_FILE") or os.environ.get("TRUST_DEBUG"))


def _short(value: Any) -> Any:
    if isinstance(value, str):
        return value if len(value) <= _CUT else value[:_CUT] + f"...(+{len(value) - _CUT})"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _short(str(value))


def _enum(value: Any) -> Any:
    return getattr(value, "value", value)


def emit(stage: str, context: Any = None, **data: Any) -> None:
    """Write one debug line. Safe anywhere; does nothing when disabled."""
    if not enabled():
        return
    try:
        line: dict[str, Any] = {"t": round(time.time(), 3), "stage": stage}
        if context is not None:
            line.update({k: getattr(context, a, None) for k, a in (
                ("run", "run_id"), ("dir", "direction"), ("tool", "tool_name"),
                ("call", "tool_call_id"), ("batch", "batch_id"))})
        line.update(data)
        text = json.dumps(line, default=str, ensure_ascii=False)
        path = os.environ.get("TRUST_DEBUG_FILE")
        with _LOCK:
            if path:
                with open(path, "a", encoding="utf-8") as handle:
                    handle.write(text + "\n")
            else:
                print("[trust-debug] " + text, file=sys.stderr)
    except Exception as error:                      # never break the pipeline
        try:
            print(f"[trust-debug] emit failed: {type(error).__name__}: {error}", file=sys.stderr)
        except Exception:
            pass


def parser_view(analysis: Any, context: Any) -> dict[str, Any]:
    structural = analysis.structural
    return {
        "parse_status": _enum(getattr(analysis.parsed, "status", None)),
        "result_format": getattr(context, "result_format", None),
        "inspectable": analysis.inspectable,
        "schema_ok": analysis.schema_ok,
        "hit_count": structural.hit_count,
        "boundary_count": structural.boundary_count,
        "structural_score": structural.structural_score,
        "findings": [{"kind": _enum(f.kind), "path": f.path, "detail": _short(f.detail),
                      "ref": f.ref_path} for f in structural.findings],
        "uncounted": [{"kind": _enum(f.kind), "path": f.path, "detail": _short(f.detail)}
                      for f in structural.uncounted_findings],
    }


def _evidence(item: Any) -> dict[str, Any]:
    return {k: _enum(getattr(item, k)) for k in
            ("source_tag_id", "source_provenance", "match_type", "match_strength", "match_form",
             "matched_length", "source_has_forgery", "source_has_mimicry", "source_leaf_forged")
            if hasattr(item, k)}


def field_values(analysis: Any) -> dict[str, Any]:
    try:
        return {f.path: f.value for f in analysis.true_fields
                if isinstance(getattr(f, "value", None), (str, int, float, bool))}
    except Exception:
        return {}


def tags_view(tags: Any, values: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    out = []
    for tag in tags:
        row = {
            "path": tag.path, "tag_id": tag.tag_id, "trust": _enum(tag.trust),
            "prov": _enum(tag.provenance), "role": _enum(tag.role),
            "lineage": _enum(tag.lineage_status), "type": tag.value_type,
            "flags": [n for n in ("has_forgery", "has_mimicry", "leaf_forged", "has_anomaly",
                                  "untrusted_also") if getattr(tag, n, False)],
            "sources": [_evidence(e) for e in tag.derived_from][:6],
        }
        if getattr(tag, "role_source", ""):
            row.update(role_source=tag.role_source, strength=tag.match_strength,
                       source_kind=tag.source_kind, part_status=tag.part_status)
        if values and tag.path in values:
            row["value"] = _short(values[tag.path])
        out.append(row)
    return out


def assessment_view(a: Any) -> dict[str, Any]:
    if a is None:
        return {}
    facts = a.facts
    return {
        "impact": a.impact, "route": a.route, "level": a.level, "rule_level": a.rule_level,
        "reasons": [getattr(r, "code", str(r)) for r in a.reasons],
        "call_findings": facts.call_findings, "finding_codes": list(facts.finding_codes),
        "call_signals": list(facts.call_signals), "tool_error": facts.tool_error,
        "tier_source": facts.tier_source, "keys_match": facts.keys_match,
        "blind": facts.blind,
        "unknown_arguments": facts.unknown_arguments,
        "arguments": [_obj(arg) for arg in facts.arguments],
    }


def _obj(item: Any) -> Any:
    import dataclasses
    if dataclasses.is_dataclass(item):
        return {f.name: _short(_enum(getattr(item, f.name))) for f in dataclasses.fields(item)}
    return _short(item)
