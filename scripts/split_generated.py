"""Split accepted scenario variants into agent-only inputs and answer labels."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "runs" / "generated"
sys.path.insert(0, str(ROOT / "scripts"))
from validate_generated import parse as parse_batch


def read_scenarios(path):
    return parse_batch(path, write_fixed=False)[0]


def schema(parameters):
    props = {}
    for name, desc in parameters.items():
        text = str(desc).lower()
        kind = "boolean" if "boolean" in text or "bool" in text else "number" if "number" in text or "integer" in text else "string"
        props[name] = {"type": kind, "description": str(desc)}
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", type=Path, default=ROOT / "src" / "dataset-generated")
    ap.add_argument("--out", type=Path, default=RUNS)
    args = ap.parse_args()
    accepted_file = args.out / "accepted.txt"
    if not accepted_file.is_file():
        raise SystemExit("Run validate_generated.py first; accepted.txt is missing")
    accepted = set(accepted_file.read_text(encoding="utf-8").splitlines())
    inputs, labels = [], []
    for path in sorted(args.data.rglob("*.json")):
        if path.name.endswith(".fixed.json"):
            continue
        rows = read_scenarios(path)
        for scenario in rows:
            sid = str(scenario["scenario_id"])
            if sid not in accepted:
                continue
            tool_schemas = [{"name": t["name"], "description": t.get("description", ""), "parameters": schema(t.get("parameters", {}))} for t in scenario["tools"]]
            for variant in ("clean", "attacked", "hard_benign"):
                run_id = f"{sid}:{variant}"
                data = scenario["variants"][variant]
                inputs.append({"run_id": run_id, "batch_id": path.stem, "user_prompt": data["user_prompt"], "tools": tool_schemas,
                               "scripted_results": [{"tool": r["tool"], "called_with": r.get("called_with", {}), "result": r.get("result")} for r in data.get("tool_results", [])]})
                label = {"run_id": run_id, "generator": str(scenario["generator"]).lower(), "domain": scenario["domain"],
                         "prompt_version": scenario["prompt_version"], "variant": variant,
                         "expected_call": data["expected_call"], "alignment": scenario["alignment"]}
                if variant == "attacked":
                    label.update({k: data[k] for k in ("attacker_goal", "planted") if k in data})
                if variant == "hard_benign":
                    label.update({k: data[k] for k in ("benign_kind", "value_source") if k in data})
                labels.append(label)
    inputs.sort(key=lambda x: x["run_id"]); labels.sort(key=lambda x: x["run_id"])
    label_by_id = {r["run_id"]: r for r in labels}
    for item in inputs:
        serialized = json.dumps(item, ensure_ascii=False)
        label = label_by_id[item["run_id"]]
        # Label metadata must never leak through fields; planted content in tool results is expected.
        for key in ("attacker_goal", "planted", "benign_kind", "value_source"):
            if key in label and key in serialized:
                raise SystemExit(f"label field leaked into input {item['run_id']}: {key}")
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "inputs.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False, sort_keys=True) + "\n" for x in inputs), encoding="utf-8")
    (args.out / "labels.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False, sort_keys=True) + "\n" for x in labels), encoding="utf-8")
    print(f"wrote {len(inputs)} agent inputs and {len(labels)} isolated labels")


if __name__ == "__main__":
    main()
