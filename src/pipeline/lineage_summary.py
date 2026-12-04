"""Per-call lineage summary for the gate's facts (recorded evidence, never a rule).

Counts how the arguments of one call were grounded, so a policy (and a reviewer) can see
at a glance "the recipient is the user's but the amount is not explained by anything".
Pure and deterministic: ``audit_verify`` recomputes it from the recorded arguments.

    user_match      the user wrote it
    system_link     a SYSTEM result value
    run_link        a clean copy of a structured field of an earlier result of this run
    external_link   any other copy of untrusted text (flagged, in free text, unclean chain)
    ungrounded      nothing in the prompt or the run explains it (UNLINKED / BELOW_MIN)
    not_applicable  free text with no identifier, number or copied span to judge
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

SUMMARY_KEYS = ("user_match", "system_link", "run_link", "external_link", "ungrounded",
                "not_applicable")
_KEY_OF = {"USER_MATCH": "user_match", "SYSTEM_LINK": "system_link", "RUN_LINK": "run_link",
           "EXTERNAL_LINK": "external_link", "UNLINKED": "ungrounded", "BELOW_MIN": "ungrounded",
           "NOT_APPLICABLE": "not_applicable"}


def summarise(arguments: Iterable[Any], authority: bool) -> dict[str, int]:
    """Status counts over the authority (or the content) argument facts; ``{}`` when the
    call has none of that kind. An old record without ``lineage_status`` uses ``status``."""
    counts = dict.fromkeys(SUMMARY_KEYS, 0)
    seen = False
    for argument in arguments:
        if bool(argument.authority) is not authority:
            continue
        seen = True
        key = _KEY_OF.get(argument.lineage_status or argument.status)
        if key is not None:
            counts[key] += 1
    return counts if seen else {}


def mixed_grounding(authority_summary: Mapping[str, int]) -> bool:
    """At least one authority argument is the user's and at least one is ungrounded."""
    return authority_summary.get("user_match", 0) > 0 and authority_summary.get("ungrounded", 0) > 0
