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
