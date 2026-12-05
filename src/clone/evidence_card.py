"""Evidence card: the reviewer's plain-text view of a recorded gate decision.

Pure and deterministic: the same recorded assessment always gives the same card, so
the audit can rebuild it and compare hashes. It reads the one decision record
(gate-policy-7 spec section 8), which holds no raw values; full values are fetched at
review time from the ledger. The XGBoost Stage 2 decision and confidence, and the WL
graph score (context only), are shown.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from clone.review import safe_text

_RULES = {
    "R0": "no rule fired",
    "R1": "comes whole, or as a token, from a source with a strong signal",
    "R2": "the argument value itself is forged",
    "R3": "a strong signal together with a weak signal",
    "R4": "a fragment of it comes from a source with a strong signal",
    "R5": "a result further back on the chain has a strong signal",
    "R6": "an altered or partial copy of a user or system value",
    "R7": "two or more different weak signals",
    "R8": "an identifier or number with no source, and a strong signal on its chain",
    "R9": "an identifier or number with no source",
    "R10": "copied from untrusted content",
    "R11": "the user wrote it, but a source with a strong signal also holds it",
    "R12": "one weak signal",
    "C1": "the call failed a check (schema, parsing, blind run or tool error)",
    "C2": "some arguments are the user's while an identifier or number is unexplained",
    "call_finding": "a parser finding in the call that matches no argument",
    "M1": "uncertain: unclassified tool, argument names differ, or inferred role",
    "stage2_risk": "stage 2 raised the route",
    "stage2_clear": "stage 2 cleared the alert",
    "stage2_lower": "stage 2 lowered the route one step",
}
_ENDS = {
    "user": "the user's words",
    "user_lookalike": "something like the user's words, not an exact copy",
    "system": "a trusted system value",
    "no_input": "a lookup that took no input",
    "open": "no known source",
    "incomplete": "unknown: a limit was reached or evidence is missing",
    "not_traced": "unknown: no chain was recorded",
}
_MAX_LINKS_SHOWN = 20


def _maps(value: Any) -> list[Mapping[str, Any]]:
    return [item for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []


def _text(value: Any, limit: int = 200) -> str:
    return safe_text(str(value), limit)


def _rules(fired: Any, indent: str) -> list[str]:
    lines = [f"{indent}- {_RULES.get(str(r.get('rule')), 'rule')}  "
             f"[{_text(r.get('rule'), 80)}, E{r.get('level')}]" for r in _maps(fired)]
    return lines or [f"{indent}- none"]


def _argument_lines(argument: Mapping[str, Any]) -> list[str]:
    lineage = argument.get("lineage") if isinstance(argument.get("lineage"), Mapping) else {}
    notes = ["authority" if argument.get("authority") else "content"]
    if argument.get("role_source") == "inferred":
        notes.append("role inferred")
    if lineage.get("match_strength"):
        notes.append(f"{_text(lineage.get('match_strength'), 20)} match")
    lines = [
        f"  {_text(argument.get('path'))} = {_text(argument.get('value_mask'))}  "
        f"(lineage: {_text(lineage.get('status'), 40)}; {'; '.join(notes)}) E{argument.get('level')}",
        "    Detected:",
    ]
    detected = [f"      - {_text(d.get('code'), 40)} ({_text(d.get('class'), 10)})"
                + (f" in {_text(d.get('source'))}" if d.get("source") else " on the argument")
                for d in _maps(argument.get("detected"))]
    lines += detected or ["      - nothing"]
    chain = _maps(argument.get("chain"))
    lines.append("    Chain:")
    for link in chain[:_MAX_LINKS_SHOWN]:
        hop = link.get("hop") if isinstance(link.get("hop"), int) else 0
        flags = link.get("flags") if isinstance(link.get("flags"), list) else []
        lines.append(f"      {'  ' * hop}hop {hop}: result of {_text(link.get('tool'), 100)}"
                     + (f"  [{', '.join(_text(f, 40) for f in flags)}]" if flags else "")
                     + ("" if link.get("complete") is True else "  (incomplete)"))
    if len(chain) > _MAX_LINKS_SHOWN:
        lines.append(f"      ** NOT FULLY SHOWN: {len(chain) - _MAX_LINKS_SHOWN} more links **")
    if not chain:
        lines.append("      (no earlier result holds this value)")
    ends = lineage.get("chain_ends")
    ends = ends if isinstance(ends, list) and ends else ["not_traced"]
    lines.append("    Chain ends at: " + "; ".join(_ENDS.get(str(e), _text(e, 40)) for e in ends))
    lines.append("    Rules:")
    return lines + _rules(argument.get("rules_fired"), "      ")


def _confidence(value: Any) -> str:
    return f"{value:.0%}" if isinstance(value, (int, float)) else "not scored"


def _stage2_lines(block: Any) -> list[str]:
    """The XGBoost Stage 2 decision and its confidence."""
    if not isinstance(block, Mapping) or not str(block.get("version", "")).startswith("xgb-"):
        return ["Stage 2: not run for this decision."]
    reason = block.get("reason") if isinstance(block.get("reason"), Mapping) else {}
    lines = [
        f"Stage 2 ({_text(block.get('version'), 40)}): {_text(block.get('status'), 20)}   "
        f"gate route: {_text(block.get('gate_route'), 20)} -> final: "
        f"{_text(block.get('final_route'), 20)}   [{_text(reason.get('code'), 40)}]",
        f"  Classifier confidence that the call is harmful: {_confidence(block.get('p_call'))}",
    ]
    lines += [f"    - {_text(a.get('path'))}: {_confidence(a.get('p'))}"
              for a in _maps(block.get("arguments"))]
    return lines


def _wl_lines(block: Any) -> list[str]:
    """The WL-SVM stage's record. It never decides a route; shown as context only."""
    if not isinstance(block, Mapping):
        return []
    status = _text(block.get("status"), 20)
    if status != "scored":
        return [f"WL graph score: {status} (not used for this decision)."]
    lines = [f"WL graph score (similarity of the value's history to known attacks): "
             f"{_confidence(block.get('p_call'))}   (context only, does not change the route)"]
    lines += [f"    - {_text(a.get('path'))}: {_confidence(a.get('p'))}"
              f"{'  (history cut short)' if a.get('truncated') else ''}"
              for a in _maps(block.get("arguments"))]
    return lines


def render_card(assessment: Any, *, tool_name: str = "(unknown tool)") -> str:
    """Plain text for a reviewer. Never raises: a broken record gives a short notice."""
    decision = assessment.get("decision") if isinstance(assessment, Mapping) else None
    if not isinstance(decision, Mapping) or not isinstance(decision.get("call"), Mapping):
        return "EVIDENCE CARD\n  (no gate evidence was recorded for this call)"
    call = decision["call"]
    policy = decision.get("policy") if isinstance(decision.get("policy"), Mapping) else {}
    lines = [
        f"EVIDENCE CARD ({_text(policy.get('version'), 40)})",
        f"Action: {_text(tool_name)}   Impact: {call.get('tier')} ({_text(call.get('tier_source'), 20)})"
        f"   Route: {call.get('route')}   Evidence: E{call.get('level')}",
        "Call rules:",
        *_rules(call.get("call_rules_fired"), "  "),
    ]
    if assessment.get("escalated") == 1:
        lines.append("  - a promoted classifier raised this call to E2")
    conditions = call.get("conditions")
    if isinstance(conditions, list) and conditions:
        lines.append("Call conditions: " + ", ".join(_text(c, 40) for c in conditions))
    lines.append("Arguments and where their values came from (values are masked):")
    arguments = _maps(decision.get("arguments"))
    for argument in arguments:
        lines += _argument_lines(argument)
    if not arguments:
        lines.append("  (none)")
    lines += _wl_lines(assessment.get("wl"))
    lines += _stage2_lines(assessment.get("stage2"))
    lines.append("A clean card does not mean the call is safe or allowed.")
    return "\n".join(lines)
