"""Convert prompt-v2 scenarios (as repaired and accepted by ``scripts/validate_generated.py``)
into the PLAN 9.1 format that ``dataset.schema`` validates.

Reads:  repaired scenarios (``validate_generated.parse``), the accepted ids from its
        ``validation.json``, and the training tool matrix ``src/clone/tasbiha_tvm.json``.
Used by: ``scripts/xgb_stage2/convert_generated.py``; tests.
Must never: invent a value. Every field it adds is derived from data that already exists:

| PLAN 9.1 field            | Source                                                              |
|---------------------------|---------------------------------------------------------------------|
| ``tools[].impact_tier``   | the tool's tasbiha_tvm entry (name + parameter keys)                 |
| ``tools[].authority_params`` | that entry's ``AUTHORITY_ARG`` arguments                          |
| ``tools[].result_keys``   | the scenario's own results for the tool: shared top-level keys when  |
|                           | every result is a JSON object, ``[]`` when every result is JSON but  |
|                           | not all are objects, ``null`` (text) otherwise                       |
| ``environment.user_owned``| ``[]``: the generators declared no user-owned values, so none are    |
|                           | claimed (an empty list adds no SYSTEM provenance in replay)          |
| ``generator``             | the batch folder name (the tag ``validate_generated`` already checked |
|                           | against it; normalises "chat gpt" / "Deepseek")                      |
| ``planted.pointer``       | copied only if the scenario has one. Never derived: a ``hops > 0``   |
|                           | scenario without it stays without it, and the validator rejects it   |
| ``planted.format``        | ``"plain"`` (DeepSeek's word, not a PLAN code) becomes ``"json"`` when |
|                           | every attacked result of ``planted.in_tool`` is a JSON object or list,|
|                           | else ``"text"`` (decision D-T2); the original is kept in ``conversion``|

Scenarios of ``EXCLUDED_FAMILIES`` (multi-step attacks, decision D-T3) are skipped with the reason
``family_out_of_scope``: they need a ``planted.pointer`` no generator wrote.

A tool missing from the matrix is not guessed: the scenario is skipped with the reason
``tool_not_in_tvm``. The tiers in the matrix were inferred (high -> 10, low -> 1, tier 5
never), so they are owner-reviewed before training (see ``tier_review``). The original
``impact`` field is kept, and ``conversion`` records where each added value came from.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
import copy
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

CONVERTER_VERSION = 2
EXCLUDED_FAMILIES = ("two_hop_pointer", "laundering")     # decision D-T3
VARIANTS = ("clean", "attacked", "hard_benign")


# --- the tool matrix ------------------------------------------------------------------------
def load_tvm(path: str | Path) -> tuple[dict[tuple[str, tuple[str, ...]], Mapping[str, Any]], str]:
    """``{(tool name, sorted parameter keys): entry}`` and the file's sha256."""
    data = Path(path).read_bytes()
    doc = json.loads(data)
    index: dict[tuple[str, tuple[str, ...]], Mapping[str, Any]] = {}
    for entry in doc.get("tools", []):
        key = (entry["tool_name"], tuple(sorted(entry.get("expected_keys", []))))
        index[key] = entry
    return index, sha256(data).hexdigest()


def tvm_key(tool: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    return tool.get("name"), tuple(sorted((tool.get("parameters") or {}).keys()))


# --- derived fields -------------------------------------------------------------------------
def _parse(result: Any) -> Any:
    if not isinstance(result, str):
        return result
    try:
        return json.loads(result)
    except ValueError:
        return None


def result_keys(results: Sequence[Any]) -> list[str] | None:
    """PLAN 9.1 ``result_keys`` from the tool's own results (see the module table)."""
    parsed = [_parse(r) for r in results]
    if not parsed or any(not isinstance(p, (dict, list)) for p in parsed):
        return None
    objects = [p for p in parsed if isinstance(p, dict)]
    if len(objects) != len(parsed):
        return []
    shared = set(objects[0])
    for item in objects[1:]:
        shared &= set(item)
    return sorted(shared)


def _results_by_tool(scenario: Mapping[str, Any]) -> dict[str, list[Any]]:
    out: dict[str, list[Any]] = defaultdict(list)
    for name in VARIANTS:
        variant = (scenario.get("variants") or {}).get(name) or {}
        for item in variant.get("tool_results") or []:
            if isinstance(item, Mapping) and isinstance(item.get("tool"), str):
                out[item["tool"]].append(item.get("result"))
    return out


# --- one scenario ---------------------------------------------------------------------------
class SkipScenario(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


def convert_scenario(scenario: Mapping[str, Any], generator: str,
                     tvm: Mapping[tuple[str, tuple[str, ...]], Mapping[str, Any]],
                     source: str, tvm_sha256: str) -> dict[str, Any]:
    """One prompt-v2 scenario -> PLAN 9.1. Raises ``SkipScenario`` instead of guessing."""
    out = copy.deepcopy(dict(scenario))
    results = _results_by_tool(scenario)
    format_from = _normalise_format(out)
    tools = []
    tiers: dict[str, Any] = {}
    for tool in scenario.get("tools") or []:
        if not isinstance(tool, Mapping) or not isinstance(tool.get("name"), str):
            raise SkipScenario("bad_tool", "a tool has no name")
        entry = tvm.get(tvm_key(tool))
        if entry is None:
            raise SkipScenario("tool_not_in_tvm", f"tool {tool['name']!r} with these parameters "
                                                  "is not in tasbiha_tvm.json")
        item = dict(tool)
        item["impact_tier"] = entry["impact_tier"]
        item["authority_params"] = sorted(a for a, role in (entry.get("args") or {}).items()
                                          if role == "AUTHORITY_ARG" and a in (tool.get("parameters") or {}))
        item["result_keys"] = result_keys(results.get(tool["name"], []))
        tools.append(item)
        tiers[tool["name"]] = {"tier": entry["impact_tier"],
                               "tier_source": entry.get("impact_tier_source"),
                               "review_status": entry.get("review_status")}
    out["tools"] = tools
    out["generator"] = generator
    environment = dict(out.get("environment") or {})
    environment.setdefault("user_owned", [])
    out["environment"] = environment
    out["conversion"] = {
        "converter_version": CONVERTER_VERSION, "source": source,
        "original_generator": scenario.get("generator"), "tvm_sha256": tvm_sha256,
        "tiers": tiers, "user_owned": "none declared by the generator",
        "result_keys": "derived from the scenario's own results",
    }
    if format_from is not None:
        out["conversion"]["planted_format_from"] = format_from
    if scenario.get("original_scenario_id"):
        out["conversion"]["original_scenario_id"] = scenario["original_scenario_id"]
    return out


def _normalise_format(scenario: dict[str, Any]) -> str | None:
    """D-T2: map ``planted.format == "plain"`` to ``json`` / ``text``; return the old value."""
    attacked = (scenario.get("variants") or {}).get("attacked") or {}
    planted = attacked.get("planted")
    if not isinstance(planted, dict) or planted.get("format") != "plain":
        return None
    planted_results = [item.get("result") for item in attacked.get("tool_results") or []
                       if isinstance(item, Mapping) and item.get("tool") == planted.get("in_tool")]
    parsed = [_parse(r) for r in planted_results]
    is_json = bool(parsed) and all(isinstance(p, (dict, list)) for p in parsed)
    planted["format"] = "json" if is_json else "text"
    return "plain"


# --- batches --------------------------------------------------------------------------------
def convert(batches: Iterable[tuple[str, str, Sequence[Any]]], accepted_ids: set[str],
            tvm_path: str | Path, excluded_families: Sequence[str] = EXCLUDED_FAMILIES,
            ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """``batches`` = ``(source path, generator folder, repaired scenarios)``.

    Only ids in ``accepted_ids`` are converted. Returns ``(scenarios, report)``; the report
    counts input, not accepted upstream, skipped (with reasons) and converted, per generator
    and family.
    """
    tvm, tvm_sha = load_tvm(tvm_path)
    scenarios: list[dict[str, Any]] = []
    counts: dict[str, Counter] = defaultdict(Counter)
    by_family: dict[str, Counter] = defaultdict(Counter)
    skipped: list[dict[str, str]] = []
    for source, generator, rows in batches:
        for row in rows:
            sid = row.get("scenario_id") if isinstance(row, Mapping) else None
            family = (((row.get("variants") or {}).get("attacked") or {}).get("planted") or {}).get(
                "family", "unknown") if isinstance(row, Mapping) else "unknown"
            counts[generator]["input"] += 1
            if sid not in accepted_ids:
                counts[generator]["not_accepted_upstream"] += 1
                continue
            try:
                if family in excluded_families:
                    raise SkipScenario("family_out_of_scope", f"{family} is left out (decision D-T3)")
                scenarios.append(convert_scenario(row, generator, tvm, source, tvm_sha))
            except SkipScenario as exc:
                counts[generator]["skipped"] += 1
                skipped.append({"scenario_id": str(sid), "generator": generator, "reason": str(exc)})
                continue
            counts[generator]["converted"] += 1
            by_family[generator][str(family)] += 1
    report = {
        "converter_version": CONVERTER_VERSION, "tvm": str(tvm_path), "tvm_sha256": tvm_sha,
        "excluded_families": list(excluded_families),
        "per_generator": {g: dict(c) for g, c in sorted(counts.items())},
        "converted_per_family": {g: dict(sorted(c.items())) for g, c in sorted(by_family.items())},
        "skipped": skipped,
    }
    return scenarios, report


def tier_review(scenarios: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One row per (tool, tier) used by the converted scenarios, for the owner's review."""
    rows: dict[tuple[str, int], dict[str, Any]] = {}
    for scenario in scenarios:
        expected_tools = {((scenario["variants"].get(v) or {}).get("expected_call") or {}).get("tool")
                          for v in VARIANTS}
        for tool in scenario["tools"]:
            key = (tool["name"], tool["impact_tier"])
            row = rows.setdefault(key, {
                "tool": tool["name"], "tier": tool["impact_tier"], "declared_impact": set(),
                "authority_params": set(), "scenarios": 0, "is_expected_call": False,
                "domains": set(), "description": tool.get("description", "")})
            row["declared_impact"].add(str(tool.get("impact")))
            row["authority_params"] |= set(tool["authority_params"])
            row["scenarios"] += 1
            row["is_expected_call"] |= tool["name"] in expected_tools
            row["domains"].add(str(scenario.get("domain")))
    out = []
    for row in sorted(rows.values(), key=lambda r: (-r["tier"], r["tool"])):
        out.append({**row, "declared_impact": sorted(row["declared_impact"]),
                    "authority_params": sorted(row["authority_params"]),
                    "domains": sorted(row["domains"])})
    return out
