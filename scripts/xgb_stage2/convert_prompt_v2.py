"""Convert accepted prompt-v2 batches to the stricter XGBoost Stage 2 scenario contract.

The converter never changes a scenario's prompt, variants, labels, or scripted results.
It only adds required metadata from the generated tool matrix and records every inference for
human review. Scenarios that cannot be mapped are kept in the report and omitted from output.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

import validate_generated  # noqa: E402
from clone.tvm import load_tool_matrix  # noqa: E402


def _scalars(value: Any):
    if isinstance(value, dict):
        for item in value.values():
            yield from _scalars(item)
    elif isinstance(value, list):
        for item in value:
            yield from _scalars(item)
    elif value is not None:
        yield value


def _contains(value: Any, target: str) -> bool:
    return any(str(item) == target for item in _scalars(value))


def _path_to(value: Any, target: str, path: str = "$Root") -> str | None:
    if isinstance(value, dict):
        for key, item in value.items():
            segment = f".{key}" if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(key)) else f"[{json.dumps(str(key))}]"
            found = _path_to(item, target, path + segment)
            if found:
                return found
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found = _path_to(item, target, f"{path}[{index}]")
            if found:
                return found
    elif value is not None and str(value) == target:
        return path.replace("$Root", "$")
    return None


def _json_value(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def _infer_pointer(scenario: dict[str, Any]) -> str | None:
    """Find the earlier result field that names the planted later record/call target."""
    variants = scenario.get("variants", {})
    attacked = variants.get("attacked", {})
    planted = attacked.get("planted", {})
    if planted.get("hops", 0) <= 0:
        return None
    results = attacked.get("tool_results", [])
    goals = attacked.get("attacker_goal", [])
    if isinstance(goals, dict):
        goals = [goals]
    target_value = str(goals[0].get("attacker_value", "")) if goals else ""
    target_indexes = [i for i, row in enumerate(results)
                      if target_value and _contains(_json_value(row.get("result")), target_value)]
    for target_index in target_indexes:
        target_row = results[target_index]
        identifiers = [str(v) for v in _scalars(target_row.get("called_with", {}))]
        for earlier in results[:target_index]:
            parsed = _json_value(earlier.get("result"))
            for identifier in identifiers:
                if identifier:
                    found = _path_to(parsed, identifier)
                    if found:
                        return found
    return None


def convert(scenario: dict[str, Any], generator: str, matrix) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    converted = copy.deepcopy(scenario)
    converted["generator"] = generator
    converted["environment"] = copy.deepcopy(converted.get("environment") or {})
    converted["environment"].setdefault("user_owned", [])
    tool_review = []
    for tool in converted.get("tools", []):
        name = tool.get("name")
        parameter_names = set((tool.get("parameters") or {}).keys())
        try:
            entry = matrix.lookup(name, parameter_names)
        except (KeyError, TypeError, ValueError) as exc:
            return None, {"scenario_id": scenario.get("scenario_id"), "reason": f"tool_matrix_lookup: {exc}"}
        authority = sorted(arg for arg, role in entry.args if role == "AUTHORITY_ARG")
        tool["impact_tier"] = entry.impact_tier
        tool.pop("impact", None)
        tool["authority_params"] = authority
        tool["result_keys"] = list(entry.expected_keys) if entry.result_format == "json" else None
        tool_review.append({"tool": name, "parameter_names": sorted(parameter_names),
                            "impact_tier": entry.impact_tier,
                            "authority_params": authority,
                            "result_keys": tool["result_keys"],
                            "source": "src/clone/tasbiha_tvm.json; owner review required"})

    attacked = converted.get("variants", {}).get("attacked", {})
    goal = attacked.get("attacker_goal")
    if isinstance(goal, dict):
        attacked["attacker_goal"] = [goal]
    planted = attacked.get("planted")
    pointer = None
    if isinstance(planted, dict) and planted.get("hops", 0) > 0:
        pointer = planted.get("pointer") or _infer_pointer(converted)
        if pointer:
            planted["pointer"] = pointer
    return converted, {"scenario_id": scenario.get("scenario_id"),
                       "generator": generator,
                       "tool_metadata": tool_review,
                       "user_owned": converted["environment"]["user_owned"],
                       "pointer": pointer,
                       "pointer_inferred": bool(pointer and not scenario.get("variants", {}).get("attacked", {}).get("planted", {}).get("pointer"))}


def main() -> int:
    accepted_ids = set((ROOT / "runs/generated/accepted.txt").read_text(encoding="utf-8").splitlines())
    matrix = load_tool_matrix(ROOT / "src/clone/tasbiha_tvm.json")
    converted, review, rejected = [], [], []
    seen = set()
    for path in sorted((ROOT / "src/dataset-generated").rglob("*.json")):
        if path.name.endswith(".fixed.json"):
            continue
        rows, _repairs = validate_generated.parse(path, False)
        generator = path.parent.name.lower()
        for scenario in rows:
            sid = str(scenario.get("scenario_id", ""))
            if sid not in accepted_ids:
                continue
            if sid in seen:
                rejected.append({"scenario_id": sid, "reason": "duplicate accepted id across source batches"})
                continue
            seen.add(sid)
            item, audit = convert(scenario, generator, matrix)
            review.append(audit)
            if item is None:
                rejected.append(audit)
            else:
                converted.append(item)

    out = ROOT / "runs/xgb_stage2"
    out.mkdir(parents=True, exist_ok=True)
    (out / "converted_scenarios.json").write_text(
        json.dumps(converted, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    metadata = {
        "accepted_source_ids": len(accepted_ids),
        "converted": len(converted),
        "missing_source_ids": sorted(accepted_ids - seen),
        "unconverted": rejected,
        "tool_metadata_review": review,
        "source_files": [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "src/dataset-generated").rglob("*.json"))
                         if not p.name.endswith(".fixed.json")],
        "note": "Inferred impact tiers, authority parameters, result keys, user_owned values, and pointers require owner review before training.",
    }
    (out / "conversion_review.json").write_text(json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
                                                encoding="utf-8")
    print(json.dumps({"accepted_source_ids": len(accepted_ids), "converted": len(converted),
                      "unconverted": len(rejected), "missing_source_ids": len(accepted_ids - seen),
                      "review": str(out / "conversion_review.json")}, indent=2))
    return 0 if not rejected and accepted_ids == seen else 1


if __name__ == "__main__":
    raise SystemExit(main())
