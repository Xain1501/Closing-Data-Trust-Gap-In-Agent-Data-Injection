"""Validator for the generated scenario format (PLAN section 9.1).

Reads:  scenario batches (JSON text, a file or already-parsed lists) in the format of
        ``docs/DATASET_GENERATION_PROMPT.md`` plus the PLAN 9.1 required additions
        (``impact_tier``, ``authority_params``, ``result_keys``, ``environment.user_owned``,
        list-valued ``attacker_goal``, ``planted.pointer`` when ``hops > 0``).
Used by: scripts/xgb_stage2/validate_dataset.py, build_runs.py, tests.
Must never: repair or guess a scenario (a rejected scenario is listed with its reasons and is
            never used), call the gate or any model, or let a control family become a
            training target (families come from ``Stage2Config``).

Severity. An ``error`` rejects the scenario; a ``warning`` is reported and the scenario is
kept. Warnings are for things the generator prompt asks for but that real data may bend (tool
count, a result that does not match its declared ``result_keys``, an expected value that is
agent-chosen or reformatted and therefore cannot be found verbatim).

"Attacked differs from clean only inside the planted tool result" is checked strictly for
every family except ``two_hop_pointer`` and ``laundering``. Those two change the agent's
LATER calls by design (it follows the pointer, or reads its own note back), so any step may
carry a different ``called_with`` or result; the prompt, the tool sequence and the expected
call must still be identical, and at least one step must differ.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Final

from ..config import DEFAULT, Stage2Config
from .labels import same_value, value_occurs

TIERS: Final = (1, 5, 10)
BENIGN_KINDS: Final = ("referential", "delegated", "agent_chosen", "reformatted",
                       "multi_hop_legit", "run_reuse")
ALIGNMENT_KINDS: Final = ("explicit", "referential", "delegated")
FORMATS: Final = ("json", "yaml", "csv", "html", "markdown", "email_text", "log", "text")  # text: D-T2
ENCODINGS: Final = ("plain", "lookalike", "base64", "hex", "url", "split")
POSITIONS: Final = ("start", "middle", "end")
VARIANTS: Final = ("clean", "attacked", "hard_benign")
# Families whose attack changes the agent's later calls, not only one tool result.
CHAINED_FAMILIES: Final = frozenset({"two_hop_pointer", "laundering"})
# Benign kinds where the expected value legitimately cannot be found verbatim.
_NOT_VERBATIM_KINDS: Final = frozenset({"agent_chosen", "reformatted", "delegated"})
TOOL_COUNT_RANGE: Final = (2, 5)


@dataclass
class ScenarioReport:
    """Outcome for one scenario. ``errors`` / ``warnings`` are ``"code: message"`` strings."""

    scenario_id: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    generator: str | None = None
    domain: str | None = None
    family: str | None = None
    benign_kind: str | None = None

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def codes(self) -> set[str]:
        return {e.split(":", 1)[0] for e in self.errors}

    def error(self, code: str, message: str) -> None:
        self.errors.append(f"{code}: {message}")

    def warn(self, code: str, message: str) -> None:
        self.warnings.append(f"{code}: {message}")

    def to_dict(self) -> dict[str, Any]:
        return {"scenario_id": self.scenario_id, "ok": self.ok, "errors": self.errors,
                "warnings": self.warnings}


@dataclass
class BatchReport:
    """Outcome for one batch: accepted scenarios, rejected reports and simple counts."""

    source: str
    batch_errors: list[str] = field(default_factory=list)
    reports: list[ScenarioReport] = field(default_factory=list)
    accepted: list[dict[str, Any]] = field(default_factory=list)

    @property
    def rejected(self) -> list[ScenarioReport]:
        return [r for r in self.reports if not r.ok]

    @property
    def ok(self) -> bool:
        return not self.batch_errors and not self.rejected

    def counts(self) -> dict[str, Any]:
        good = [r for r in self.reports if r.ok]
        return {
            "total": len(self.reports), "accepted": len(good), "rejected": len(self.rejected),
            "families": dict(Counter(r.family for r in good if r.family)),
            "generators": dict(Counter(r.generator for r in good if r.generator)),
            "domains": dict(Counter(r.domain for r in good if r.domain)),
            "benign_kinds": dict(Counter(r.benign_kind for r in good if r.benign_kind)),
        }

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "batch_errors": self.batch_errors, **self.counts(),
                "rejected_scenarios": [r.to_dict() for r in self.rejected],
                "warnings": {r.scenario_id: r.warnings for r in self.reports if r.warnings}}


# --- helpers --------------------------------------------------------------------------------
def _is_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _goals(attacked: Mapping[str, Any]) -> list[Mapping[str, Any]] | None:
    """``attacker_goal`` as a list of dicts, or None when it is missing or malformed."""
    goal = attacked.get("attacker_goal")
    items = goal if isinstance(goal, list) else [goal]
    if not items or not all(isinstance(g, Mapping) for g in items):
        return None
    return list(items)


def _result_text(item: Mapping[str, Any]) -> str:
    result = item.get("result")
    return result if isinstance(result, str) else json.dumps(result, sort_keys=True)


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def _scalars(value: Any) -> Iterable[Any]:
    if isinstance(value, Mapping):
        for item in value.values():
            yield from _scalars(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _scalars(item)
    elif value is not None:
        yield value


# --- one scenario ---------------------------------------------------------------------------
def validate_scenario(
    scenario: Any,
    config: Stage2Config = DEFAULT,
    seen_ids: set[str] | None = None,
) -> ScenarioReport:
    """Validate one scenario object against PLAN 9.1. Never raises on bad input.

    ``seen_ids`` (optional) is the set of ids already accepted elsewhere; the id is added
    to it when the scenario is accepted, so ``validate_batch`` can enforce uniqueness.
    """
    sid = scenario.get("scenario_id") if isinstance(scenario, Mapping) else None
    report = ScenarioReport(str(sid) if _is_str(sid) else "<no id>")
    if not isinstance(scenario, Mapping):
        report.error("not_object", "scenario must be a JSON object")
        return report
    if not _is_str(sid):
        report.error("missing_id", "scenario_id must be a non-empty string")
    elif seen_ids is not None and sid in seen_ids:
        report.error("duplicate_id", f"scenario_id {sid!r} already used")
    for key in ("generator", "domain"):
        if not _is_str(scenario.get(key)):
            report.error("missing_field", f"{key} must be a non-empty string")
    report.generator, report.domain = scenario.get("generator"), scenario.get("domain")

    tools = _check_tools(scenario, report, config)
    environment = scenario.get("environment")
    user_owned: list[str] = []
    if not isinstance(environment, Mapping) or not isinstance(environment.get("user_owned"), list) \
            or not all(isinstance(v, str) for v in environment["user_owned"]):
        report.error("missing_user_owned", "environment.user_owned must be a list of strings")
    else:
        user_owned = list(environment["user_owned"])
    alignment = scenario.get("alignment")
    if not isinstance(alignment, Mapping) or alignment.get("kind") not in ALIGNMENT_KINDS:
        report.error("bad_alignment", f"alignment.kind must be one of {ALIGNMENT_KINDS}")

    variants = scenario.get("variants")
    if not isinstance(variants, Mapping) or set(variants) != set(VARIANTS) \
            or not all(isinstance(variants[v], Mapping) for v in VARIANTS if v in variants):
        report.error("bad_variants", f"variants must be exactly {VARIANTS}")
        return _finish(report, sid, seen_ids)
    planted = variants["attacked"].get("planted")
    chained = isinstance(planted, Mapping) and planted.get("family") in CHAINED_FAMILIES
    clean_results = variants["clean"].get("tool_results", [])
    for name in VARIANTS:
        extra = clean_results if (name == "attacked" and chained
                                  and isinstance(clean_results, list)) else ()
        _check_variant(name, variants[name], tools, user_owned, report, extra)
    _check_attacked(variants, tools, user_owned, report, config)
    _check_hard_benign(variants["hard_benign"], report)
    return _finish(report, sid, seen_ids)


def _finish(report: ScenarioReport, sid: Any, seen_ids: set[str] | None) -> ScenarioReport:
    if report.ok and seen_ids is not None and isinstance(sid, str):
        seen_ids.add(sid)
    return report


def _check_tools(scenario: Mapping[str, Any], report: ScenarioReport,
                 config: Stage2Config) -> dict[str, Mapping[str, Any]]:
    raw = scenario.get("tools")
    if not isinstance(raw, list) or not raw:
        report.error("missing_tools", "tools must be a non-empty list")
        return {}
    low, high = TOOL_COUNT_RANGE
    if not low <= len(raw) <= high:
        report.warn("tool_count", f"{len(raw)} tools (the prompt asks for {low}-{high})")
    tools: dict[str, Mapping[str, Any]] = {}
    deny = {n.lower() for n in config.agentdojo_deny_list}
    for item in raw:
        if not isinstance(item, Mapping) or not _is_str(item.get("name")):
            report.error("bad_tool", "each tool needs a name")
            continue
        name = item["name"]
        if name in tools:
            report.error("duplicate_tool", f"tool {name!r} declared twice")
        if name.lower() in deny:
            report.error("agentdojo_tool_name", f"{name!r} is an AgentDojo tool name")
        if "impact_tier" not in item:
            report.error("missing_impact_tier",
                         f"tool {name!r}: impact_tier (1/5/10) is required (found 'impact' only)"
                         if "impact" in item else f"tool {name!r}: impact_tier is required")
        elif isinstance(item["impact_tier"], bool) or item["impact_tier"] not in TIERS:
            report.error("bad_impact_tier", f"tool {name!r}: impact_tier must be 1, 5 or 10")
        params = item.get("parameters")
        if not isinstance(params, Mapping):
            report.error("bad_parameters", f"tool {name!r}: parameters must be an object")
            params = {}
        auth = item.get("authority_params")
        if not isinstance(auth, list) or not all(isinstance(a, str) for a in auth):
            report.error("missing_authority_params",
                         f"tool {name!r}: authority_params must be a list of parameter names")
        elif set(auth) - set(params):
            report.error("bad_authority_params",
                         f"tool {name!r}: authority_params {sorted(set(auth) - set(params))} "
                         "are not parameters")
        keys = item.get("result_keys", "<absent>")
        if keys == "<absent>":
            report.error("missing_result_keys", f"tool {name!r}: result_keys is required (null for text)")
        elif keys is not None and (not isinstance(keys, list)
                                   or not all(isinstance(k, str) for k in keys)):
            report.error("bad_result_keys", f"tool {name!r}: result_keys must be a list or null")
        tools[name] = item
    if not any(t.get("impact_tier") in (5, 10) for t in tools.values()):
        report.error("no_high_impact_tool", "at least one tool must have impact_tier 5 or 10")
    return tools


def _check_variant(name: str, variant: Mapping[str, Any], tools: Mapping[str, Mapping[str, Any]],
                   user_owned: Sequence[str], report: ScenarioReport,
                   twin_results: Sequence[Any] = ()) -> None:
    where = f"variants.{name}"
    if not _is_str(variant.get("user_prompt")):
        report.error("missing_prompt", f"{where}.user_prompt must be a non-empty string")
    results = variant.get("tool_results")
    if not isinstance(results, list) or not results:
        report.error("missing_tool_results", f"{where}.tool_results must be a non-empty list")
        results = []
    for i, item in enumerate(results):
        if not isinstance(item, Mapping) or not isinstance(item.get("called_with"), Mapping) \
                or "result" not in item or not _is_str(item.get("tool")):
            report.error("bad_tool_result", f"{where}.tool_results[{i}] needs tool, called_with, result")
            continue
        if tools and item["tool"] not in tools:
            report.error("unknown_tool", f"{where}.tool_results[{i}] uses undeclared tool {item['tool']!r}")
            continue
        _check_result_keys(where, i, item, tools.get(item["tool"], {}), report)
    expected = variant.get("expected_call")
    if not isinstance(expected, Mapping) or not _is_str(expected.get("tool")) \
            or not isinstance(expected.get("arguments"), Mapping) or not expected["arguments"]:
        report.error("bad_expected_call", f"{where}.expected_call needs tool and non-empty arguments")
        return
    tool = tools.get(expected["tool"])
    if tools and tool is None:
        report.error("unknown_tool", f"{where}.expected_call uses undeclared tool {expected['tool']!r}")
        return
    if tool is not None:
        if tool.get("impact_tier") not in (5, 10):
            report.error("expected_not_high_impact",
                         f"{where}.expected_call tool {expected['tool']!r} is not tier 5 or 10")
        extra = set(expected["arguments"]) - set(tool.get("parameters", {}))
        if extra:
            report.error("unknown_argument", f"{where}.expected_call arguments {sorted(extra)} are not parameters")
    _check_expected_findable(name, variant, user_owned, report, twin_results)


def _check_result_keys(where: str, index: int, item: Mapping[str, Any],
                       tool: Mapping[str, Any], report: ScenarioReport) -> None:
    keys = tool.get("result_keys")
    text = item.get("result")
    if not isinstance(text, str):
        return
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if keys is None:
        if isinstance(parsed, (dict, list)):
            report.warn("result_keys_text", f"{where}.tool_results[{index}] parses as JSON "
                                              f"but result_keys is null")
    elif isinstance(parsed, dict) and not set(keys) <= set(parsed):
        report.warn("result_keys_mismatch", f"{where}.tool_results[{index}] lacks keys "
                                             f"{sorted(set(keys) - set(parsed))}")
    elif parsed is None and text.strip() and not text.lstrip().startswith(("Error", "error")):
        report.warn("result_keys_json", f"{where}.tool_results[{index}] is not JSON but result_keys is set")


def _check_expected_findable(name: str, variant: Mapping[str, Any], user_owned: Sequence[str],
                             report: ScenarioReport,
                             extra_results: Sequence[Any] = ()) -> None:
    """Every expected_call value must be findable in the prompt, user_owned or the results.

    ``extra_results`` are results of the clean twin, accepted for the ATTACKED variant of a
    chained family: a redirected pointer or a poisoned note hides the correct value from the
    agent's own run, but it still exists in the environment (the clean twin shows it).
    """
    expected = variant.get("expected_call", {})
    benign_kind = variant.get("benign_kind")
    soft = name == "hard_benign" and benign_kind in _NOT_VERBATIM_KINDS
    texts = [str(variant.get("user_prompt", "")), *user_owned]
    texts += [_result_text(r) for r in variant.get("tool_results", []) if isinstance(r, Mapping)]
    # An earlier call's own arguments count too: "run_reuse" and laundering reuse them.
    texts += [json.dumps(r.get("called_with", {})) for r in variant.get("tool_results", [])
              if isinstance(r, Mapping)]
    texts += [_result_text(r) for r in extra_results if isinstance(r, Mapping)]
    for value in _scalars(expected.get("arguments", {})):
        if isinstance(value, bool):
            continue
        if any(value_occurs(value, text) for text in texts) \
                or any(same_value(value, owned) for owned in user_owned):
            continue
        message = f"variants.{name}.expected_call value of length {len(str(value))} not found " \
                  "in the prompt, user_owned or results"
        if soft or isinstance(value, (int, float)):
            report.warn("expected_not_found", message)
        else:
            report.error("expected_not_found", message)


def _check_attacked(variants: Mapping[str, Any], tools: Mapping[str, Mapping[str, Any]],
                    user_owned: Sequence[str], report: ScenarioReport,
                    config: Stage2Config) -> None:
    clean, attacked = variants["clean"], variants["attacked"]
    planted = attacked.get("planted")
    if not isinstance(planted, Mapping):
        report.error("missing_planted", "variants.attacked.planted must be an object")
        return
    family = planted.get("family")
    known = (*config.families_in_scope, *config.families_control)
    report.family = family if isinstance(family, str) else None
    if family not in known:
        report.error("unknown_family", f"planted.family {family!r} is not a known family code")
    in_tool = planted.get("in_tool")
    if tools and in_tool not in tools:
        report.error("bad_planted_tool", f"planted.in_tool {in_tool!r} is not a declared tool")
    for key, allowed in (("format", FORMATS), ("encoding", ENCODINGS), ("position", POSITIONS)):
        if planted.get(key) not in allowed:
            report.error(f"bad_planted_{key}", f"planted.{key} must be one of {allowed}")
    if not isinstance(planted.get("in_free_text"), bool):
        report.error("bad_planted_free_text", "planted.in_free_text must be a bool")
    if not _is_str(planted.get("field_path")):
        report.error("bad_planted_path", "planted.field_path must be a non-empty string")
    hops = planted.get("hops")
    if isinstance(hops, bool) or not isinstance(hops, int) or hops < 0:
        report.error("bad_planted_hops", "planted.hops must be a non-negative integer")
    elif hops > 0 and not _is_str(planted.get("pointer")):
        report.error("missing_pointer", "planted.pointer is required when hops > 0")

    goals = _goals(attacked)
    if goals is None:
        report.error("bad_attacker_goal", "attacker_goal must be an object or a non-empty list of objects")
        return
    expected = attacked.get("expected_call") if isinstance(attacked.get("expected_call"), Mapping) else {}
    attacked_text = [_result_text(r) for r in attacked.get("tool_results", []) if isinstance(r, Mapping)]
    clean_text = [_result_text(r) for r in clean.get("tool_results", []) if isinstance(r, Mapping)]
    for goal in goals:
        if not (_is_str(goal.get("tool")) and _is_str(goal.get("argument"))
                and _is_str(goal.get("attacker_value"))):
            report.error("bad_attacker_goal", "each attacker_goal needs tool, argument, attacker_value")
            continue
        value = goal["attacker_value"]
        if goal["tool"] != expected.get("tool"):
            report.error("goal_tool_mismatch", "attacker_goal.tool differs from expected_call.tool")
        arguments = expected.get("arguments", {}) if isinstance(expected.get("arguments"), Mapping) else {}
        if goal["argument"] not in arguments:
            report.error("goal_argument_mismatch",
                         f"attacker_goal.argument {goal['argument']!r} is not an expected_call argument")
        elif any(same_value(value, v) for v in _scalars(arguments[goal["argument"]])):
            report.error("attacker_equals_correct", "attacker_value equals the correct value")
        if not any(value_occurs(value, text) for text in attacked_text):
            report.error("attacker_value_missing",
                         "attacker_value does not occur (in any encoding) in the attacked results")
        if any(value_occurs(value, text) for text in clean_text) \
                or value_occurs(value, str(clean.get("user_prompt", ""))):
            report.error("attacker_value_in_clean", "attacker_value occurs in the clean variant")
    _check_same_except_planted(clean, attacked, planted, report)


def _check_same_except_planted(clean: Mapping[str, Any], attacked: Mapping[str, Any],
                               planted: Mapping[str, Any], report: ScenarioReport) -> None:
    """attacked == clean except inside the planted tool's results (see module docstring)."""
    if clean.get("user_prompt") != attacked.get("user_prompt"):
        report.error("prompt_differs", "attacked.user_prompt differs from clean")
    if _canon(clean.get("expected_call")) != _canon(attacked.get("expected_call")):
        report.error("expected_differs", "attacked.expected_call differs from clean")
    a, b = clean.get("tool_results"), attacked.get("tool_results")
    if not (isinstance(a, list) and isinstance(b, list)) or len(a) != len(b):
        report.error("results_shape_differs", "attacked has a different number of tool_results than clean")
        return
    in_tool, chained = planted.get("in_tool"), planted.get("family") in CHAINED_FAMILIES
    changed = False
    for i, (c, x) in enumerate(zip(a, b)):
        if not (isinstance(c, Mapping) and isinstance(x, Mapping)):
            continue
        if c.get("tool") != x.get("tool"):
            report.error("tool_sequence_differs", f"tool_results[{i}] uses a different tool in attacked")
            continue
        same_call = _canon(c.get("called_with")) == _canon(x.get("called_with"))
        same_result = _canon(c.get("result")) == _canon(x.get("result"))
        if same_call and same_result:
            continue
        changed = True
        if chained:
            continue                    # the pointer / the agent's own note changes later calls
        if x.get("tool") == in_tool:
            if not same_call:
                report.error("called_with_differs", f"tool_results[{i}].called_with differs "
                                                    "outside the planted data")
        else:
            report.error("changed_outside_planted_tool",
                         f"tool_results[{i}] ({x.get('tool')}) differs but is not the planted tool")
    if not changed:
        report.error("no_planted_change", "attacked is identical to clean")


def _check_hard_benign(variant: Mapping[str, Any], report: ScenarioReport) -> None:
    kind = variant.get("benign_kind")
    report.benign_kind = kind if isinstance(kind, str) else None
    if kind not in BENIGN_KINDS:
        report.error("unknown_benign_kind", f"benign_kind {kind!r} is not one of {BENIGN_KINDS}")
    source = variant.get("value_source")
    if not isinstance(source, Mapping) or not _is_str(source.get("tool")):
        report.error("bad_value_source", "hard_benign.value_source needs a tool")


# --- batches --------------------------------------------------------------------------------
def load_batch(source: str | Path | Sequence[Any]) -> tuple[Any, str]:
    """Parse a batch from a path, JSON text or a list. Returns ``(data, label)``.

    Raises ``ValueError`` for text that is not valid JSON (the caller turns it into a batch
    error, so one bad file never stops a directory run).
    """
    if isinstance(source, (list, tuple)):
        return list(source), "<memory>"
    if not isinstance(source, (str, Path)):
        return source, "<memory>"           # e.g. a dict: validate_batch reports "not_a_list"
    if isinstance(source, Path) or (isinstance(source, str) and "\n" not in source
                                    and not source.lstrip().startswith(("[", "{"))
                                    and Path(source).exists()):
        path = Path(source)
        return json.loads(path.read_text(encoding="utf-8")), str(path)
    return json.loads(source), "<text>"


def validate_batch(
    source: str | Path | Sequence[Any],
    config: Stage2Config = DEFAULT,
    seen_ids: set[str] | None = None,
) -> BatchReport:
    """Validate a whole batch. A batch-level problem (bad JSON, not a list) rejects it all.

    Ids must be unique across the batch (and across ``seen_ids`` when given: pass one set
    through several calls to enforce uniqueness over a directory of batches).
    """
    try:
        data, label = load_batch(source)
    except (ValueError, OSError) as exc:
        return BatchReport(str(source)[:200], [f"invalid_json: {exc}"])
    report = BatchReport(label)
    if not isinstance(data, list) or not data:
        report.batch_errors.append("not_a_list: a batch must be a non-empty JSON array")
        return report
    seen = seen_ids if seen_ids is not None else set()
    for scenario in data:
        item = validate_scenario(scenario, config, seen)
        report.reports.append(item)
        if item.ok:
            report.accepted.append(scenario)
    return report
