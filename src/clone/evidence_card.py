"""Evidence card: the reviewer's plain-text view of a recorded gate assessment.

Pure and deterministic: the same recorded assessment always gives the same card, so
the audit can rebuild it and compare hashes. It reads only the recorded mapping (no
raw values, no model output) and says plainly what is not known.

The card shows, for each authority argument, its backward chain with the flags on
each link, the rule reasons in words, trial reasons that did not count, and unknowns.
Stage 2 runs in shadow mode, so the card never shows its score.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from clone.review import safe_text

_REASONS = {
    "flagged_source_strong": "comes whole from a forged or mimicking field, and no trusted source explains it",
    "flagged_source": "linked to a forged or mimicking field (weaker link)",
    "user_value_in_flagged_source": "the user wrote it, but a forged or mimicking field also holds it",
    "odd_characters": "the address or host has unusual characters",
    "ungrounded_argument": "matches neither the user's words nor a trusted system value",
    "exposed_run": "ungrounded, and an earlier result in this run had a parser finding",
    "untrusted_also": "trusted value that an untrusted source also holds",
    "source_anomaly": "a source has unusual structure (information only: benchmark-calibrated)",
    "call_finding": "the call itself has a parser finding",
    "schema_failure": "the call does not match the tool's schema",
    "unreliable_parse": "the call could not be read reliably",
    "unknown_argument": "the call has an argument the tool profile does not know",
    "blind_run": "evidence for this run is incomplete (blind run)",
    "content_flagged_source": "a content argument (not an authority argument) is linked to a forged or mimicking field",
    "content_flagged_source_strong": "a content argument comes whole from a forged or mimicking field",
    "unclassified_tool": "the tool is not in the trust matrix; routed as the highest impact tier (information only)",
    "flagged_on_path": "a forged or mimicking field further back on the chain chose what was fetched",
}
_USER_MATCH = "looks like a value the user wrote, but is not an exact copy ({kind})"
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


def _reason_text(code: str) -> str:
    if code in _REASONS:
        return _REASONS[code]
    if code.endswith("_value"):
        return _USER_MATCH.format(kind=code[:-len("_value")])
    return code


def _reason_lines(reasons: Any) -> list[str]:
    lines = []
    for reason in reasons if isinstance(reasons, list) else []:
        if not isinstance(reason, Mapping):
            continue
        code, path = str(reason.get("code")), reason.get("path")
        where = f"{safe_text(str(path), 200)}: " if path else ""
        lines.append(f"  - {where}{_reason_text(code)}  [{safe_text(code, 80)}, E{reason.get('level')}]")
    return lines or ["  - none"]


def _flags(link: Mapping[str, Any]) -> str:
    names = [label for key, label in (("forgery", "FORGED"), ("mimicry", "MIMICS A REAL FIELD"),
                                      ("leaf_forged", "inside a forged field"),
                                      ("anomaly", "anomaly (information only)"),
                                      ("mention", "mention")) if link.get(key) is True]
    return f"  [{', '.join(names)}]" if names else ""


def _chain_lines(argument: Mapping[str, Any]) -> list[str]:
    chain = argument.get("chain") if isinstance(argument.get("chain"), list) else []
    lines = []
    for link in chain[:_MAX_LINKS_SHOWN]:
        if not isinstance(link, Mapping):
            continue
        ref = str(link.get("ref") or "")
        field = ref.split(":", 1)[1] if ":" in ref else "(unknown field)"
        hop = link.get("hop") if isinstance(link.get("hop"), int) else 0
        lines.append(
            f"      {'  ' * hop}{safe_text(str(link.get('via')), 200)} <- "
            f"{safe_text(str(link.get('tool')), 100)} result {safe_text(field, 200)} "
            f"({safe_text(str(link.get('provenance')), 20)}){_flags(link)}")
    if len(chain) > _MAX_LINKS_SHOWN:
        lines.append(f"      ** NOT FULLY SHOWN: {len(chain) - _MAX_LINKS_SHOWN} more links **")
    if not lines:
        lines.append("      (no earlier result holds this value)")
    ends = argument.get("chain_ends", ["not_traced"])
    ends = ends if isinstance(ends, list) and ends else ["not_traced"]
    lines.append("    Chain ends at: " + "; ".join(_ENDS.get(str(end), safe_text(str(end), 40)) for end in ends))
    return lines


def _unknowns(facts: Mapping[str, Any], arguments: list[Any]) -> list[str]:
    found = []
    if facts.get("blind") is True:
        found.append("this run is blind: some earlier evidence was lost or arrived late")
    if facts.get("parse_health") not in ("clean", "salvaged_repr"):
        found.append(f"the call was not read cleanly ({safe_text(str(facts.get('parse_health')), 40)})")
    if facts.get("schema_ok") is None:
        found.append("the call was not checked against a schema")
    if isinstance(facts.get("unknown_arguments"), int) and facts["unknown_arguments"] > 0:
        found.append(f"{facts['unknown_arguments']} argument(s) have no known role")
    for argument in arguments:
        ends = argument.get("chain_ends") or ["not_traced"]
        path = safe_text(str(argument.get("path")), 200)
        if "open" in ends:
            found.append(f"{path}: no known source (joined, decoded or typed by the model?)")
        if "incomplete" in ends or "not_traced" in ends:
            found.append(f"{path}: the chain is incomplete")
        if "user_lookalike" in ends:
            found.append(f"{path}: like the user's value but not exact")
    return found


def render_card(assessment: Any, *, tool_name: str = "(unknown tool)") -> str:
    """Plain text for a reviewer. Never raises: a broken record gives a short notice."""
    if not isinstance(assessment, Mapping) or not isinstance(assessment.get("facts"), Mapping):
        return "EVIDENCE CARD\n  (no gate evidence was recorded for this call)"
    facts = assessment["facts"]
    arguments = [a for a in facts.get("arguments", []) if isinstance(a, Mapping)] \
        if isinstance(facts.get("arguments"), list) else []
    level = assessment.get("level")
    lines = [
        f"EVIDENCE CARD ({safe_text(str(assessment.get('policy_version')), 40)})",
        f"Action: {safe_text(tool_name, 200)}   Impact: {assessment.get('impact')}   "
        f"Route: {assessment.get('route')}   Evidence: E{level}",
        "Why (rules that decided):",
        *_reason_lines(assessment.get("reasons")),
    ]
    if assessment.get("escalated") == 1:
        lines.append("  - a promoted classifier raised this call to E2")
    logged = assessment.get("logged_reasons")
    if logged:
        lines += ["Trial rules (logged only, NOT used for this decision):", *_reason_lines(logged)]
    lines.append("Authority arguments and where their values came from:")
    if not arguments:
        lines.append("  (none)")
    summary = facts.get("lineage_summary")
    if isinstance(summary, Mapping) and summary:
        shown = ", ".join(f"{safe_text(str(k), 20)} {v}" for k, v in summary.items()
                          if isinstance(v, int) and v)
        lines.append(f"  Grounding of the authority arguments: {shown or 'none'}"
                     + ("  [MIXED: some are the user's, some are not explained]"
                        if facts.get("mixed_grounding") is True else ""))
    for argument in arguments:
        exact = argument.get("lineage_status") or argument.get("status")
        notes = [f"role {safe_text(str(argument.get('role')), 20)}"
                 + (" (inferred)" if argument.get("role_source") == "inferred" else "")
                 ] if argument.get("role") else []
        if argument.get("authority") is False:
            notes.append("content argument" + (", judged by its parts" if argument.get("part_derived") else ""))
        if argument.get("match_strength"):
            notes.append(f"{safe_text(str(argument.get('match_strength')), 20)} match"
                         + (f" in {safe_text(str(argument.get('source_kind')), 20).replace('_', ' ')}"
                            if argument.get("source_kind") else ""))
        lines.append(f"  {safe_text(str(argument.get('path')), 200)}  "
                     f"(lineage: {safe_text(str(exact), 40)}"
                     + (f"; {'; '.join(notes)}" if notes else "") + ")")
        lines += _chain_lines(argument)
    unknowns = _unknowns(facts, arguments)
    lines += ["Not known:", *(f"  - {item}" for item in unknowns)] if unknowns else ["Not known: nothing flagged"]
    if facts.get("call_findings"):
        codes = facts.get("finding_codes") if isinstance(facts.get("finding_codes"), list) else []
        lines.append("Parser findings in the call: " + ", ".join(safe_text(str(c), 200) for c in codes[:10]))
    lines.append("Stage 2: shadow mode, no score used for this decision.")
    lines.append("A clean card does not mean the call is safe or allowed.")
    return "\n".join(lines)
