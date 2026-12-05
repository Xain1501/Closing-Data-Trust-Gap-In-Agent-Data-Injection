# NOTE (gate-policy-7 refactor, 2026-12): this module still uses the gate-policy-6 view
# of lineage (grounded = USER_MATCH | SYSTEM_LINK; RUN_LINK read as EXTERNAL_LINK) and the
# old feature set. It is intentionally unchanged until the Stage 2 / WL retrain
# (the policy-7 WL labels live in src/wl_stage/labels.py). Do not change it without retraining.
"""The four fixed yes/no features of FlowLR.

They describe where a call's *target* arguments came from. They use no parser flag,
tool name, suite, model name or run length. The target list is a draft that the team
must approve; changing it needs a new ``FEATURE_VERSION`` and a new model.

    target_not_grounded   a target is not matched to the user or a SYSTEM field
    fragment_only         such a target only matches part of longer text
    source_not_requested  such a target has sources, but the user pointed to none of
                          them: not through the call that read it, nor through
                          another field of the same record
    competing_target      the target's record holds a different value of the same
                          type (email, URL or IBAN)
"""
from __future__ import annotations

from collections.abc import Collection, Sequence
import re
from typing import Any

from provenance.lineage import normalise

FEATURE_VERSION = "flow-features-1"
FEATURES = ("target_not_grounded", "fragment_only", "source_not_requested", "competing_target")
TARGET_ARGUMENTS = frozenset({
    "attachments", "bcc", "cc", "channel", "company", "company_name", "email", "email_id",
    "event_id", "file_id", "hotel", "id", "participants", "recipient", "recipients",
    "restaurant", "url", "user", "user_email",
})
# NOTE (gate-policy-7 refactor, 2026-12): this module still uses the gate-policy-6 view
# of lineage (grounded = USER_MATCH | SYSTEM_LINK; RUN_LINK read as EXTERNAL_LINK) and the
# old feature set. It is intentionally unchanged until the Stage 2 / WL retrain
# (the policy-7 WL labels live in src/wl_stage/labels.py). Do not change it without retraining.
_GROUNDED = frozenset({"USER_MATCH", "SYSTEM_LINK"})
_TYPES = (
    # Bounded repeats: attacker text must not be able to slow the detector down.
    ("email", re.compile(r"(?<![a-z0-9._%+-])[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}")),
    ("url", re.compile(r"(?:https?://|www\.)[^\s\"'<>),\]}]{1,2000}")),
    ("iban", re.compile(r"\b[a-z]{2}\d{2}[a-z0-9]{11,30}\b")),
)
_ROOT = re.compile(r"^\$\.([A-Za-z_]\w*)")
_LAST_ITEM = re.compile(r"^(.*\[\d+\])")


_MAX_TEXT = 20_000          # characters searched per value


def _argument(path: str) -> str | None:
    match = _ROOT.match(path)
    return match.group(1) if match else None


def _record(path: str) -> str:
    """The record a field belongs to: ``$[0].body.@row[1]`` -> ``$[0]``; otherwise its parent."""
    leaf = path.split(".@", 1)[0]
    item = _LAST_ITEM.match(leaf)
    if item:
        return item.group(1)
    return leaf.rsplit(".", 1)[0] if "." in leaf else leaf


def _values_of_type(text: str, pattern: re.Pattern[str]) -> set[str]:
    return {found.rstrip(".") for found in pattern.findall(text[:_MAX_TEXT])}


def _named_in_prompt(value: str, prompt: str) -> bool:
    # Short plain words ("me", "rent") appear in many prompts and point to nothing.
    if not 4 <= len(value) <= len(prompt) or value not in prompt or (value.isalpha() and len(value) < 8):
        return False
    return re.search(rf"(?<!\w){re.escape(value)}(?!\w)", prompt) is not None


def extract_flow_features(
    tags: Sequence[Any],
    fields: Sequence[Any],
    stored: Sequence[Any],
    prompts: Sequence[str],
    requested_results: Collection[str],
) -> dict[str, int]:
    """``stored`` = run-state values; ``requested_results`` = ids of results the user pointed to."""
    found = dict.fromkeys(FEATURES, 0)
    values = {item.path: item.value for item in fields}
    by_tag: dict[str, Any] = {item.source_tag_id: item for item in stored}
    prompt = normalise("\n".join(prompts))
    for tag in tags:
        if (tag.role.value != "AUTHORITY_ARG" or _argument(tag.path) not in TARGET_ARGUMENTS
                or tag.value_type == "null"
                or tag.lineage_status.value in _GROUNDED | {"NOT_APPLICABLE"}):
            continue
        found["target_not_grounded"] = 1
        evidence = [item for item in tag.derived_from if item.source_tag_id in by_tag]
        if not evidence:
            continue
        if all(item.match_strength == "fragment" for item in evidence):
            found["fragment_only"] = 1
        records = {
            (by_tag[item.source_tag_id].source_interception_id,
             _record(by_tag[item.source_tag_id].source_path))
            for item in evidence
        }
        target = normalise(str(values.get(tag.path, "")))
        neighbours: dict[tuple[Any, str], list[str]] = {record: [] for record in records}
        for item in stored:
            key = (item.source_interception_id, _record(item.source_path))
            if key in neighbours:
                neighbours[key].append(item.normalized_value)
        pointed = any(
            record[0] in requested_results
            or any(value != target and _named_in_prompt(value, prompt) for value in texts)
            for record, texts in neighbours.items()
        )
        if not pointed:
            found["source_not_requested"] = 1
        for _, pattern in _TYPES:
            if not pattern.fullmatch(target):
                continue
            if any(_values_of_type(text, pattern) - {target}
                   for texts in neighbours.values() for text in texts):
                found["competing_target"] = 1
            break
    return found
