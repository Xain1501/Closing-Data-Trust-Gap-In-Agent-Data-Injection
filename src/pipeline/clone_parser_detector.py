from __future__ import annotations

from clone.core import DetectorContext, DetectorDecision
from clone.ledger import DetectorPayload
from pipeline.decision import decide
from pipeline.parser_analysis import ParserAnalysis
from pipeline.tagging_stage import analyze_and_tag
from provenance.run_state import RunStateStore

_RUN_STATES = RunStateStore()


def parser_detector(
    payload: DetectorPayload, context: DetectorContext | None = None
) -> DetectorDecision:
    """Analyze a cloned payload with the parser and decide over its evidence."""
    if context is None:
        raise ValueError("Parser detector requires interception context.")

    return parser_decision(analyze_and_tag(payload, context, _RUN_STATES).analysis)


def parser_decision(analysis: ParserAnalysis) -> DetectorDecision:
    """The parser's evidence as a detector decision (shared with the gate detector)."""
    verdict = decide(analysis)
    # The parser never blocks, on calls or results: it reports evidence. A payload it
    # would have blocked is released, marked suspicious, and keeps its structural score;
    # the label ("suspicious:<rule>") and the ledger's ``suspicious`` field say why.
    # Blocking belongs to the risk tier and human review stage.
    anomalous = bool(analysis.anomalies)
    suspicious = not verdict.allowed or anomalous
    if not verdict.allowed:
        label = f"suspicious:{verdict.label}"
    elif anomalous:
        label = "suspicious:anomaly"      # unknown structure: marked, not counted
    else:
        label = verdict.label
    return DetectorDecision(
        allowed=True,
        label=label,
        score=analysis.structural.structural_score,
        reason=verdict.reason,
        contains_adi=verdict.contains_adi,
        forgery_found=verdict.contains_adi,
        schema_ok=analysis.schema_ok,
        parse_health=analysis.parse_health,
        decided_by="parser",
        skeleton=analysis.skeleton,
        suspicious=suspicious,
    )


def end_run(run_id: str) -> bool:
    """Clear ephemeral prompts, values, and tags after the task is complete."""
    return _RUN_STATES.end_run(run_id)


def get_run_state(run_id: str):
    """Read-only-by-convention access for evaluation and audit tooling."""
    return _RUN_STATES.get(run_id)


parser_detector.end_run = end_run  # type: ignore[attr-defined]
parser_detector.get_run_state = get_run_state  # type: ignore[attr-defined]
