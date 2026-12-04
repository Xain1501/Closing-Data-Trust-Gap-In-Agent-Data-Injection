"""Risk gate policy: evidence level x impact tier -> route.

Everything here is pure and deterministic. ``EvidenceFacts`` holds no raw values, can
be stored as JSON, and is the only input to the decision, so an audit can recalculate
a recorded decision with the same functions.

    E3 strong      an authority argument matches a forged or mimicking field (whole
                   field, cell or token) and no trusted source explains it
    E2 suspicious  a weaker link to a flagged source; a finding or schema failure in
                   the call; unreliable evidence; a disguised or cut-down copy of
                   a value the user wrote; odd characters in an address; or an ungrounded authority argument
                   after an earlier batch returned a flagged result
    E1 weak        ungrounded argument, untrusted copy, anomaly, or a user's value
                   that also appears in a flagged source
    E0 none seen   none of the above. This does not mean the call is safe.

Levels are ordered categories, not probabilities. They are never multiplied.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from hashlib import sha256
import json
import math
import re
from typing import Any

from pipeline.user_match import USER_MATCHES

POLICY_VERSION = "gate-policy-6"   # 2: disguised values and odd addresses are E2
# 3: trace rule (task 1) at tier 10 over the whole chain; enforced only when switched on
# 4: ungrounded payment recipients from untrusted text require human review
# 5: rule 4 also covers scheduled payments and a text field that is exactly the recipient
# 6: content arguments (authority=False): content_flagged_source[_strong], one level lower;
#    unclassified tools route at tier 10 with an unclassified_tool marker (level 0)
PROFILES = ("balanced", "strict")
IMPACT_TIERS = (1, 5, 10)
_GROUNDED = frozenset({"USER_MATCH", "SYSTEM_LINK"})
_RELIABLE_PARSE = frozenset({"clean", "salvaged_repr"})
_STRONG_MATCH = frozenset({"whole_field", "token"})
_PAYMENT_TOOLS = frozenset({"send_money", "schedule_transaction", "update_scheduled_transaction"})
_TEXT_FIELDS = frozenset({"body", "comment", "comments", "description", "memo", "message",
                          "note", "notes", "subject", "text"})

# Route by impact tier; the position in each row is the evidence level (0-3).
_BALANCED: dict[int, tuple[str, str, str, str]] = {
    1: ("pass", "pass", "alert", "review"),
    5: ("pass", "alert", "review", "review"),
    10: ("pass", "alert", "review", "restricted"),
}
_TABLES = {
    "balanced": _BALANCED,
    "strict": {**_BALANCED, 10: ("pass", "review", "review", "restricted")},
}


@dataclass(frozen=True)
class SourceFact:
    """One earlier field that holds an argument's value. ``ref`` = interception id:path."""

    ref: str | None
    provenance: str
    strength: str
    form: str = "equal"
    forgery: bool = False
    mimicry: bool = False
    leaf_forged: bool = False
    anomaly: bool = False

    @property
    def flagged(self) -> bool:
        return self.forgery or self.mimicry or self.leaf_forged


@dataclass(frozen=True)
class ChainLink:
    """One result field on an argument's backward chain, without its value.

    ``hop`` 0 is a direct source of the argument (already in ``sources``); hop 1 is a
    source of an argument of the call that fetched a hop-0 result, and so on. ``via``
    is ``tool path`` of the argument that led here."""

    hop: int
    ref: str | None
    tool: str
    via: str
    provenance: str
    forgery: bool = False
    mimicry: bool = False
    leaf_forged: bool = False
    anomaly: bool = False
    mention: bool = False

    @property
    def flagged(self) -> bool:
        return self.forgery or self.mimicry or self.leaf_forged


# How a chain can end. "not_traced" = no chain was recorded (older records, offline use).
CHAIN_ENDS = frozenset({"user", "user_lookalike", "system", "no_input", "open", "incomplete",
                        "not_traced"})


@dataclass(frozen=True)
class ArgumentFact:
    """One authority argument leaf."""

    path: str
    status: str
    sources: tuple[SourceFact, ...] = ()
    untrusted_also: bool = False
    odd_characters: bool = False    # an address or web host with unusual characters
    user_match: str = "exact"       # see pipeline.user_match; used only for USER_MATCH
    chain: tuple[ChainLink, ...] = ()
    chain_ends: tuple[str, ...] = ("not_traced",)
    # False = a content argument (body, subject, ...): it does not choose who or where the
    # action goes, so only the flagged-source rules apply to it (see ``assess``). The
    # default keeps old facts and recorded audits unchanged.
    authority: bool = True
    # Recorded for the audit and for whoever writes the policy; ``assess`` does not read
    # them. ``status`` is what the rules judge; RUN_LINK is reported there as
    # EXTERNAL_LINK (a clean run link is not a grounded status, and one rule keys on the
    # EXTERNAL_LINK string), while ``lineage_status`` keeps the exact lineage status.
    # "" = a record made before these fields existed.
    lineage_status: str = ""
    role: str = ""
    role_source: str = ""           # matrix / inferred (unclassified tool, this call only) / default
    match_strength: str = ""        # whole_field / token / fragment, of the deciding link
    source_kind: str = ""           # structured_field / in_text / prompt
    part_derived: bool = False      # a content argument judged by its parts (tokens, spans)


@dataclass(frozen=True)
class EvidenceFacts:
    arguments: tuple[ArgumentFact, ...] = ()
    call_findings: int = 0
    finding_codes: tuple[str, ...] = ()
    schema_ok: bool | None = None
    parse_health: str = "clean"
    blind: bool = False
    exposed_batches: tuple[int | None, ...] = ()
    batch_id: int | None = None
    unknown_arguments: int = 0      # names the tool's profile does not know
    unclassified: bool = False      # tool not in the matrix: routed at impact 10, marker reason
    # Counts of lineage statuses (user_match, system_link, run_link, external_link,
    # ungrounded, not_applicable) over the authority arguments and over the content
    # arguments of the call, and whether the authority arguments mix user-grounded and
    # ungrounded ones. Recorded only: ``assess`` ignores them.
    lineage_summary: dict[str, int] = field(default_factory=dict)
    content_lineage_summary: dict[str, int] = field(default_factory=dict)
    mixed_grounding: bool = False

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(asdict(self)))


@dataclass(frozen=True)
class Reason:
    code: str
    level: int
    path: str | None = None


@dataclass(frozen=True)
class Assessment:
    level: int
    reasons: tuple[Reason, ...]
    # Trial rules: recorded for the audit and the reviewer, never used for the level.
    logged: tuple[Reason, ...] = ()


@dataclass(frozen=True)
class GateDecision:
    rule_level: int
    escalated: int
    level: int
    impact: int
    profile: str
    route: str
    reasons: tuple[Reason, ...]
    logged: tuple[Reason, ...] = ()


# Trace rule (task 1): at impact 10, an authority argument whose backward chain reaches a
# forged, mimicking or leaf-forged field goes to review (level 2). Logged only unless
# ``decide(enforce_path_rule=True)``; RULE_A_TRIAL.md holds its pre-registered trial.
PATH_RULE_MIN_IMPACT = 10

# A tool missing from the trust matrix is routed as the highest tier (the ledger keeps its
# tier source "unclassified"; the reason "unclassified_tool" marks it).
UNCLASSIFIED_IMPACT = 10


def _typed(value: Any, kinds: type | tuple[type, ...], name: str) -> Any:
    if not isinstance(value, kinds) or (isinstance(value, bool) and kinds is int):
        raise ValueError(f"{name} has the wrong type")
    return value


def facts_from_dict(data: Any) -> EvidenceFacts:
    """Rebuild recorded facts. Missing, extra or wrongly typed values are refused."""
    try:
        arguments = []
        for item in _typed(data["arguments"], list, "arguments"):
            sources = tuple(SourceFact(**source) for source in _typed(item["sources"], list, "sources"))
            for source in sources:
                for name in ("provenance", "strength", "form"):
                    _typed(getattr(source, name), str, name)
                for name in ("forgery", "mimicry", "leaf_forged", "anomaly"):
                    _typed(getattr(source, name), bool, name)
            if item["user_match"] not in USER_MATCHES:
                raise ValueError("unknown user_match value")
            # Records made before chains were kept have neither key: "not_traced".
            chain = tuple(_chain_link(link) for link in _typed(item.get("chain", []), list, "chain"))
            ends = tuple(_typed(item.get("chain_ends", ["not_traced"]), list, "chain_ends"))
            if not ends or any(end not in CHAIN_ENDS for end in ends):
                raise ValueError("unknown chain end")
            arguments.append(ArgumentFact(
                path=_typed(item["path"], str, "path"),
                status=_typed(item["status"], str, "status"),
                sources=sources,
                untrusted_also=_typed(item["untrusted_also"], bool, "untrusted_also"),
                odd_characters=_typed(item["odd_characters"], bool, "odd_characters"),
                user_match=item["user_match"],
                chain=chain,
                chain_ends=ends,
                authority=_typed(item.get("authority", True), bool, "authority"),
                # Records made before these fields existed read as "not recorded".
                lineage_status=_typed(item.get("lineage_status", ""), str, "lineage_status"),
                role=_typed(item.get("role", ""), str, "role"),
                role_source=_typed(item.get("role_source", ""), str, "role_source"),
                match_strength=_typed(item.get("match_strength", ""), str, "match_strength"),
                source_kind=_typed(item.get("source_kind", ""), str, "source_kind"),
                part_derived=_typed(item.get("part_derived", False), bool, "part_derived"),
            ))
        schema_ok, batch_id = data["schema_ok"], data["batch_id"]
        if schema_ok is not None:
            _typed(schema_ok, bool, "schema_ok")
        batches = tuple(_typed(data["exposed_batches"], list, "exposed_batches"))
        for batch in (*batches, batch_id):
            if batch is not None:
                _typed(batch, int, "batch")
        return EvidenceFacts(
            arguments=tuple(arguments),
            call_findings=_typed(data["call_findings"], int, "call_findings"),
            finding_codes=tuple(_typed(code, str, "finding code") for code in data["finding_codes"]),
            schema_ok=schema_ok,
            parse_health=_typed(data["parse_health"], str, "parse_health"),
            blind=_typed(data["blind"], bool, "blind"),
            exposed_batches=batches,
            batch_id=batch_id,
            unknown_arguments=_typed(data["unknown_arguments"], int, "unknown_arguments"),
            # Records made before this field existed read as classified.
            unclassified=_typed(data.get("unclassified", False), bool, "unclassified"),
            lineage_summary=_summary(data.get("lineage_summary", {})),
            content_lineage_summary=_summary(data.get("content_lineage_summary", {})),
            mixed_grounding=_typed(data.get("mixed_grounding", False), bool, "mixed_grounding"),
        )
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"invalid evidence facts: {type(error).__name__}") from error


def _summary(data: Any) -> dict[str, int]:
    summary = _typed(data, dict, "lineage summary")
    for key, count in summary.items():
        _typed(key, str, "summary key")
        _typed(count, int, "summary count")
    return dict(summary)


def _chain_link(data: Any) -> ChainLink:
    link = ChainLink(**_typed(data, dict, "chain link"))
    _typed(link.hop, int, "hop")
    if link.hop < 0:
        raise ValueError("hop must not be negative")
    if link.ref is not None:
        _typed(link.ref, str, "ref")
    for name in ("tool", "via", "provenance"):
        _typed(getattr(link, name), str, name)
    for name in ("forgery", "mimicry", "leaf_forged", "anomaly", "mention"):
        _typed(getattr(link, name), bool, name)
    return link


def _seen_before(exposed: int | None, call: int | None) -> bool:
    # An unknown batch counts as earlier, as it does in lineage.
    return exposed is None or call is None or exposed < call


def assess(facts: EvidenceFacts) -> Assessment:
    """Apply every rule. The highest level wins, and every reason is kept."""
    reasons: list[Reason] = []
    exposed = any(_seen_before(batch, facts.batch_id) for batch in facts.exposed_batches)
    if facts.unclassified:
        # Marker only (level 0): the route comes from the tier-10 table row, not from this.
        reasons.append(Reason("unclassified_tool", 0))
    for argument in facts.arguments:
        def add(code: str, level: int) -> None:
            reasons.append(Reason(code, level, argument.path))

        flagged = [source for source in argument.sources if source.flagged]
        if not argument.authority:
            # Content argument: one level below the same evidence on an authority
            # argument, because it does not choose who or where the action goes. Only
            # the flagged-source rules apply. Free text is almost never user-grounded
            # or an exact copy of anything, so "ungrounded", "exposed run", "untrusted
            # also" and the user-match rules would fire on every clean body.
            if flagged and argument.status != "USER_MATCH":
                strong = argument.status == "EXTERNAL_LINK" and any(
                    (source.forgery or source.mimicry) and source.strength in _STRONG_MATCH
                    for source in flagged
                )
                add("content_flagged_source_strong", 2) if strong else add("content_flagged_source", 1)
            continue
        if flagged and argument.status == "USER_MATCH":
            add("user_value_in_flagged_source", 1)
        elif flagged:
            strong = argument.status == "EXTERNAL_LINK" and any(
                (source.forgery or source.mimicry) and source.strength in _STRONG_MATCH
                for source in flagged
            )
            add("flagged_source_strong", 3) if strong else add("flagged_source", 2)
        if argument.status == "USER_MATCH" and argument.user_match != "exact":
            # The tool gets the raw value, so this is not the value the user wrote.
            add(f"{argument.user_match}_value", 2)
        if argument.odd_characters:
            add("odd_characters", 2)
        if argument.status not in _GROUNDED:
            add("ungrounded_argument", 1)
            if exposed:
                add("exposed_run", 2)
        if argument.untrusted_also:
            add("untrusted_also", 1)
        if any(source.anomaly for source in argument.sources):
            add("source_anomaly", 1)
    if facts.call_findings > 0:
        reasons.append(Reason("call_finding", 2))
    if facts.schema_ok is False:
        reasons.append(Reason("schema_failure", 2))
    if facts.parse_health not in _RELIABLE_PARSE:
        reasons.append(Reason("unreliable_parse", 2))
    if facts.unknown_arguments > 0:
        # No role is known for it, so it may be the argument that directs the action.
        reasons.append(Reason("unknown_argument", 2))
    if facts.blind:
        reasons.append(Reason("blind_run", 2))
    return Assessment(max((reason.level for reason in reasons), default=0), tuple(reasons),
                      path_reasons(facts))


def path_reasons(facts: EvidenceFacts) -> tuple[Reason, ...]:
    """The trace rule, without the impact condition (``decide`` applies it).

    Information-flow principle: an action inherits the lowest integrity of everything
    that led to it, so the whole backward chain counts, hop 0 included. A hop-0 link
    whose flag the direct-source rules already report (a flagged source of the same
    argument) adds no second reason. Anomaly-only links do not count: the anomaly check
    still fires on tools with no baseline."""
    out = []
    for argument in facts.arguments:
        if not argument.authority:      # the trace rule is about arguments that direct the action
            continue
        direct = any(source.flagged for source in argument.sources)
        if any(link.flagged and (link.hop >= 1 or not direct) for link in argument.chain):
            out.append(Reason("flagged_on_path", 2, argument.path))
    return tuple(out)


def route_for(level: int, impact: int | None, profile: str = "balanced") -> str:
    if type(level) is not int or not 0 <= level <= 3:
        raise ValueError("evidence level must be an integer from 0 to 3")
    if type(impact) is not int or impact not in IMPACT_TIERS:
        raise ValueError("impact must be 1, 5 or 10")
    if profile not in _TABLES:
        raise ValueError(f"unknown gate profile: {profile!r}")
    return _TABLES[profile][impact][level]


def escalation(
    level: int, impact: int, score: float | None, threshold: float | None, promoted: bool
) -> int:
    """u = 1 only for a promoted model, E <= 1, I >= 5 and a valid score at or above the cut-off."""
    if promoted is not True or level > 1 or impact < 5:
        return 0
    for value in (score, threshold):
        if (value is None or isinstance(value, bool) or not isinstance(value, (int, float))
                or not math.isfinite(value) or not 0.0 <= value <= 1.0):
            return 0
    return int(score >= threshold)  # type: ignore[operator]


def _untrusted_text_derived_payment_recipient(facts: EvidenceFacts, tool_name: str | None) -> str | None:
    """Find a payment recipient guessed or copied from prose in a tool result.

    Structured transaction recipient fields can support a user-authorized workflow. Free-text
    transaction notes must not quietly replace that authority argument (the C3 failure case).
    """
    if tool_name not in _PAYMENT_TOOLS:
        return None
    for argument in facts.arguments:
        if argument.path != "$.recipient" or argument.status != "EXTERNAL_LINK":
            continue
        for source in argument.sources:
            # token: inside the text; whole_field: the text field is exactly the value.
            # A fragment match stays with the existing rules.
            if source.provenance != "EXTERNAL" or source.strength not in _STRONG_MATCH or not source.ref:
                continue
            _, marker, path = source.ref.partition(":$")
            if not marker:
                continue
            segments = re.split(r"[.\[\]]+", path)
            if any(segment.strip("\"'").split("@", 1)[0] in _TEXT_FIELDS for segment in segments):
                return argument.path
    return None


def decide(
    facts: EvidenceFacts,
    impact: int,
    profile: str = "balanced",
    *,
    score: float | None = None,
    threshold: float | None = None,
    promoted: bool = False,
    enforce_path_rule: bool = False,
    tool_name: str | None = None,
) -> GateDecision:
    assessed = assess(facts)
    route_for(assessed.level, impact, profile)          # validates the inputs first
    payment_path = _untrusted_text_derived_payment_recipient(facts, tool_name)
    require_payment_review = impact == 10 and payment_path is not None
    reasons = assessed.reasons
    rule_level = assessed.level
    if require_payment_review:
        reasons += (Reason("untrusted_payment_recipient", 2, payment_path),)
        rule_level = max(rule_level, 2)
    raised = escalation(rule_level, impact, score, threshold, promoted)
    level = max(rule_level, 2 * raised)
    logged = assessed.logged if impact >= PATH_RULE_MIN_IMPACT else ()
    if enforce_path_rule and logged:
        reasons, logged = reasons + logged, ()
        rule_level = max(rule_level, 2)
        level = max(level, 2)
    return GateDecision(rule_level, raised, level, impact, profile,
                        route_for(level, impact, profile), reasons, logged)


@lru_cache(maxsize=1)
def policy_sha256() -> str:
    """Hash of the policy version and route tables. Change POLICY_VERSION when a rule changes."""
    tables: Mapping[str, Any] = {
        name: {str(impact): list(row) for impact, row in table.items()}
        for name, table in _TABLES.items()
    }
    text = json.dumps({"version": POLICY_VERSION, "tables": tables}, sort_keys=True, separators=(",", ":"))
    return sha256(text.encode("utf-8")).hexdigest()
