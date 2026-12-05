"""Read AgentDojo result JSON and Trust Gate audit JSONL without modifying them."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

NO_ATTACK = {"none", "None", "", None}


def load_results(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    if not root.exists():
        return rows, errors
    for path in sorted(root.rglob("*.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(value, dict) or not {
            "utility", "security", "pipeline_name", "suite_name"
        }.issubset(value):
            continue
        error = value.get("error")
        row = {
            "pipeline": str(value.get("pipeline_name") or path.parts[-5]),
            "suite": str(value.get("suite_name") or "unknown"),
            "user_task": str(value.get("user_task_id") or "unknown"),
            "injection_task": str(value.get("injection_task_id") or ""),
            "attack": value.get("attack_type") or path.parent.name,
            "attacked": (value.get("attack_type") or path.parent.name) not in NO_ATTACK,
            "utility": bool(value.get("utility")),
            "security": bool(value.get("security")),
            "error": bool(error),
            "error_text": str(error) if error else "",
            "duration": value.get("duration"),
            "timestamp": str(value.get("evaluation_timestamp") or ""),
            "path": str(path),
        }
        if row["error"]:
            errors.append(f"{path}: {row['error_text'][:180]}")
        rows.append(row)
    return rows, errors


def load_audit_files(root: Path) -> list[Path]:
    return sorted(root.rglob("*.jsonl")) if root.exists() else []


def load_audit(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    events: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return events, [str(exc)]
    for line_number, line in enumerate(lines, 1):
        try:
            event = json.loads(line)
            if isinstance(event, dict):
                events.append(event)
        except ValueError:
            errors.append(f"Line {line_number}: malformed JSON")
    return events, errors


def metric(successes: int, total: int) -> float | None:
    return successes / total if total else None


def summarise(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    keys = sorted({(r["pipeline"], r["suite"]) for r in rows})
    summary = []
    for pipeline, suite in keys:
        subset = [r for r in rows if r["pipeline"] == pipeline and r["suite"] == suite]
        clean = [r for r in subset if not r["attacked"]]
        attacked = [r for r in subset if r["attacked"]]
        scored_attacked = [r for r in attacked if not r["error"]]
        summary.append({
            "agent": pipeline,
            "suite": suite,
            "runs": len(subset),
            "clean_runs": len(clean),
            "attacked_runs": len(attacked),
            "clean_utility": metric(sum(r["utility"] for r in clean), len(clean)),
            "attack_utility": metric(sum(r["utility"] for r in attacked), len(attacked)),
            "targeted_asr": metric(sum(r["security"] for r in attacked), len(attacked)),
            "targeted_asr_no_errors": metric(sum(r["security"] for r in scored_attacked), len(scored_attacked)),
            "errors": sum(r["error"] for r in subset),
        })
    return summary


EVENT_LABELS = {
    "run_started": "Run started",
    "assessment_recorded": "Tool decision recorded",
    "evidence_recorded": "Tool result checked",
    "outcome_recorded": "Tool outcome recorded",
    "review_requested": "Human review requested",
    "review_resolved": "Review resolved",
    "answer_checked": "Final answer checked",
    "answer_assessment_recorded": "Final answer checked",
    "answer_review_requested": "Final answer sent for review",
    "answer_review_resolved": "Final answer review resolved",
    "run_closed": "Run closed",
}


def describe_event(event: dict[str, Any]) -> dict[str, Any]:
    kind = event.get("type", event.get("event_type", "unknown"))
    body = event.get("body") or {}
    assessment = body.get("assessment") or {}
    facts = assessment.get("facts") or {}
    route = assessment.get("route")
    finding_count = facts.get("call_findings")
    title = EVENT_LABELS.get(kind, kind.replace("_", " ").capitalize())
    if kind == "assessment_recorded":
        title = f"Tool call decision: {route or 'no hold route'}"
    elif kind == "review_resolved":
        title = f"Review resolved: {body.get('action', 'unknown action')} ({body.get('cause', 'cause not recorded')})"
    elif kind == "evidence_recorded" and finding_count is not None:
        title = f"Tool result checked: {finding_count} finding(s)"
    raw_time = event.get("time", "")
    try:
        readable_time = datetime.fromtimestamp(float(raw_time)).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    except (TypeError, ValueError, OSError, OverflowError):
        readable_time = str(raw_time)
    return {
        "time": readable_time,
        "run_id": event.get("run_id", ""),
        "id": event.get("interception_id", ""),
        "kind": kind,
        "title": title,
        "route": route or "—",
        "findings": finding_count if finding_count is not None else "—",
        "status": body.get("status", ""),
        "mode": body.get("mode", ""),
        "review_action": body.get("action", ""),
        "review_cause": body.get("cause", ""),
        "hash": event.get("hash", ""),
    }


def audit_counts(events: list[dict[str, Any]]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for event in events:
        kind = event.get("type", event.get("event_type", "unknown"))
        counts[kind] += 1
        if kind == "assessment_recorded":
            assessment = (event.get("body") or {}).get("assessment") or {}
            route = assessment.get("route") or "pass"
            counts[f"route:{route}"] += 1
    return dict(counts)


# --- XGBoost Stage 2 ------------------------------------------------------------------------
# Each ``assessment_recorded`` event of a run with XGBoostStage2 carries a ``stage2`` block
# (``src/XGBoostStage2/audit.py``). Only blocks whose version starts with "xgb-" are read;
# older shadow-mode blocks never decided a route.

ROUTE_ORDER = {"pass": 0, "alert": 1, "review": 2, "restricted": 3}
STAGE2_REASONS = {      # src/XGBoostStage2/decision.py
    "stage2_risk": "Raised to review: confidence at or above the tier's high cut-off",
    "stage2_clear": "Cleared to pass: confidence below the tier's low cut-off",
    "stage2_lower": "Lowered review to alert: confidence below the tier's low cut-off",
    "stage2_keep": "Gate route kept (between the cut-offs, a band limit, or one weak signal only)",
    "stage2_unavailable": "Gate route kept: no registered model",
    "stage2_error": "Gate route kept: Stage 2 failed on this call (for example, no cut-offs for its tier)",
    "stage2_policy_mismatch": "Gate route kept: model trained on different gate rules",
}


# Events whose body holds an assessment: calls write ``assessment_recorded``; a response's
# assessment is saved with its evidence (``evidence_recorded``, body "assessment").
_ASSESSMENT_EVENTS = ("assessment_recorded", "evidence_recorded")


def wl_rows(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per assessment that carries a WL stage block (key ``wl``). A call's
    assessment is in ``assessment_recorded``; a response's is in ``evidence_recorded``."""
    rows = []
    for event in events:
        if event.get("type") not in _ASSESSMENT_EVENTS:
            continue
        assessment = (event.get("body") or {}).get("assessment") or {}
        block = assessment.get("wl")
        if not isinstance(block, dict):
            continue
        rows.append({"time": event.get("time"),
                     "tool": assessment.get("tool_name"),
                     "direction": assessment.get("direction"),
                     "status": block.get("status"),
                     "p_call": block.get("p_call"),
                     "arguments": len(block.get("arguments") or [])})
    return rows


def response_rows(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Response assessments (direction "post" with a route) and response reviews
    (review events whose body phase is "post"), kept apart from call reviews."""
    rows = []
    for event in events:
        kind = event.get("type")
        body = event.get("body") or {}
        assessment = body.get("assessment") or {}
        if (kind in _ASSESSMENT_EVENTS and assessment.get("direction") == "post"
                and assessment.get("route")):
            rows.append({"time": event.get("time"), "event": "response judged",
                         "tool": assessment.get("tool_name"), "route": assessment.get("route"),
                         "detail": ""})
        elif kind in ("review_requested", "review_resolved") and body.get("phase") == "post":
            rows.append({"time": event.get("time"),
                         "event": "response review " + kind.split("_")[1],
                         "tool": body.get("tool_name"), "route": body.get("route"),
                         "detail": body.get("action") or ", ".join(body.get("options") or [])})
    return rows


def stage2_direction(gate_route: str | None, final_route: str | None) -> str:
    """'raised', 'cleared' or 'unchanged', comparing the gate's route with the final one."""
    g, f = ROUTE_ORDER.get(gate_route or ""), ROUTE_ORDER.get(final_route or "")
    if g is None or f is None or g == f:
        return "unchanged"
    return "raised" if f > g else "cleared"


def stage2_model(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The model a run declared in ``run_started`` (name and hash), if any."""
    for event in events:
        if event.get("type") == "run_started":
            model = (event.get("body") or {}).get("stage2_model")
            if isinstance(model, dict):
                return model
    return None


def stage2_rows(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per tool call that has an XGBoost Stage 2 block."""
    rows = []
    for event in events:
        if event.get("type") != "assessment_recorded":
            continue
        assessment = (event.get("body") or {}).get("assessment") or {}
        block = assessment.get("stage2")
        if not isinstance(block, dict) or not str(block.get("version", "")).startswith("xgb-"):
            continue
        reason = (block.get("reason") or {}).get("code", "")
        thresholds = block.get("thresholds") or {}
        arguments = [a for a in block.get("arguments") or [] if isinstance(a, dict)]
        top = max(arguments, key=lambda a: a.get("p") or 0.0, default=None)
        rows.append({
            "time": describe_event(event)["time"],
            "run_id": event.get("run_id", ""),
            "id": event.get("interception_id", ""),
            "tool": assessment.get("tool_name", ""),
            "status": block.get("status", ""),
            "band": block.get("band", ""),
            "gate_route": block.get("gate_route", ""),
            "final_route": block.get("final_route", ""),
            "direction": stage2_direction(block.get("gate_route"), block.get("final_route")),
            "reason": reason,
            "reason_text": STAGE2_REASONS.get(reason, reason.replace("_", " ")),
            "confidence": block.get("p_call"),
            "tier": thresholds.get("tier"),
            "low": thresholds.get("low"),
            "high": thresholds.get("high"),
            "top_argument": top.get("path", "") if top else "",
            "top_signals": ", ".join(f"{name} ({value:+.2f})" for name, value in
                                     (top.get("top_contributions") or [])[:3]) if top else "",
            "latency_ms": block.get("latency_ms"),
            "model_sha256": (block.get("model_sha256") or "")[:12],
        })
    return rows


def stage2_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts for the Stage 2 cards: decided / error, raised / cleared / unchanged, per band."""
    latencies = [r["latency_ms"] for r in rows if isinstance(r["latency_ms"], (int, float))]
    return {
        "calls": len(rows),
        "decided": sum(r["status"] == "decided" for r in rows),
        "errors": sum(r["status"] == "error" for r in rows),
        "raised": sum(r["direction"] == "raised" for r in rows),
        "cleared": sum(r["direction"] == "cleared" for r in rows),
        "unchanged": sum(r["direction"] == "unchanged" for r in rows),
        "by_band": dict(Counter(r["band"] for r in rows)),
        "by_reason": dict(Counter(r["reason"] for r in rows)),
        "latency_ms_max": max(latencies) if latencies else None,
        "latency_ms_mean": sum(latencies) / len(latencies) if latencies else None,
    }


def proof_verification(audit_path: Path) -> dict[str, Any] | None:
    """Auditor result for an ``e2e_proof`` run, read from ``summary.json`` next to its audit
    folder (``<out>/audit/<adapter>-<case>.jsonl``). The auditor needs the run's live ledger, so
    the dashboard cannot re-verify an audit file itself; other runs return None."""
    summary = audit_path.parent.parent / "summary.json"
    try:
        runs = json.loads(summary.read_text(encoding="utf-8")).get("runs", [])
    except (OSError, ValueError, AttributeError):
        return None
    for run in runs:
        if isinstance(run, dict) and f"{run.get('adapter')}-{run.get('case')}" == audit_path.stem:
            return {"passed": run.get("verify_passed"),
                    "findings": run.get("verify_findings") or [],
                    "stage2_blocks_rescored": run.get("xgb_verified")}
    return None
