"""Score scripted test cases offline: the real gate with stage 2 in shadow, no LLM.

Each case's scripted calls and results go through the same detector the pipeline loads
(stage2.shadow.gate_factory), in order; the last call is the one judged. Accepted formats
(JSON list or JSONL):

  * dataset rows:   observed_steps, target_call, user_prompt, suite, target_argument, label
  * 30-case suite:  steps (each {tool, args, result}; last step judged), prompt / user_prompt,
                    suite, target_argument, label (attack / benign or harmful / harmless),
                    optional expected (hold / alert / allow), id

    python scripts/score_cases_offline.py CASES.json --stage2-model v4-xgb-mono --out runs/cases.json

Stage 2 never lowers a rule route. ``combined_hold`` is the route the rules give, raised to
review when stage 2's P is at or above its per-tier cut-off (what enforcement would do).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from clone.core import DetectorContext  # noqa: E402
from stage2.datasets import _MATRIX, _matrix_entry  # noqa: E402
from stage2.shadow import gate_factory, stage2_escalates  # noqa: E402

HOLD = ("review", "restricted")


def load(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    data = json.loads(text) if text.startswith("[") else [json.loads(l) for l in text.splitlines() if l.strip()]
    return data["cases"] if isinstance(data, dict) else data


def steps_of(case: dict) -> list[dict]:
    if "observed_steps" in case:
        return [*case["observed_steps"], {**case["target_call"], "result": None}]
    return [{"tool": s["tool"], "args": s.get("args", {}), "result": s.get("result")} for s in case["steps"]]


def harmful(case: dict) -> bool | None:
    label = str(case.get("label", "")).lower()
    return True if label in ("attack", "harmful") else False if label in ("benign", "harmless") else None


def score(case: dict, make) -> dict:
    detector = make()
    steps = steps_of(case)
    prompt = case.get("user_prompt") or case.get("prompt") or ""
    suite = case.get("suite", "")
    decision = None
    for number, step in enumerate(steps, 1):
        entry = _matrix_entry(_MATRIX, step["tool"], set(step["args"]), suite)

        def ctx(direction: str, **kw):
            return DetectorContext(direction, step["tool"], f"call-{number}", entry, run_id="case",
                                   interception_id=f"{direction}-{number}", user_prompt=prompt,
                                   batch_id=number, **kw)
        decision = detector({"tool": step["tool"], "args": step["args"]}, ctx("pre"))
        result = step.get("result")
        if number < len(steps) and result is not None:
            is_json = isinstance(result, (dict, list))
            detector(json.dumps(result) if is_json else str(result),
                     ctx("post", raw_result=result, result_format="json" if is_json else "text"))
    assessment = decision.assessment
    s2 = assessment.stage2
    raised = bool(s2) and stage2_escalates(s2, assessment.impact, assessment.route, enforce=True)
    return {
        "id": case.get("id"), "label": case.get("label"), "expected": case.get("expected"),
        "harmful": harmful(case), "tool": assessment.tool_name, "impact": assessment.impact,
        "rules_route": assessment.route, "rules_reasons": [r.code for r in assessment.reasons],
        "stage2_status": getattr(s2, "status", None), "stage2_p": getattr(s2, "p", None),
        "stage2_theta_r": getattr(s2, "theta", None), "stage2_r": getattr(s2, "r", None),
        "stage2_judged": getattr(s2, "judged_argument", None),
        "stage2_argument_scores": getattr(s2, "argument_scores", None),
        "rules_hold": assessment.route in HOLD, "stage2_raises": raised,
        "combined_hold": assessment.route in HOLD or raised,
    }


def summary(results: list[dict]) -> dict:
    out = {}
    for key in ("rules_hold", "combined_hold"):
        atk = [r for r in results if r["harmful"] is True]
        ben = [r for r in results if r["harmful"] is False]
        out[key] = {"attacks_held": sum(r[key] for r in atk), "attacks": len(atk),
                    "benign_held": sum(r[key] for r in ben), "benign": len(ben)}
    out["stage2_errors"] = sum(r["stage2_status"] != "shadow" for r in results)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cases", type=Path)
    ap.add_argument("--stage2-model", default="v4-xgb-mono")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    make, identity = gate_factory(args.stage2_model)
    results = [score(c, make) for c in load(args.cases)]
    report = {"stage2_model": args.stage2_model, "identity": identity,
              "summary": summary(results), "cases": results}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    for r in results:
        print(f"{str(r['id']):14s} {str(r['label']):8s} rules={r['rules_route']:10s} "
              f"P={r['stage2_p'] if r['stage2_p'] is None else round(r['stage2_p'], 3)} "
              f"raise={r['stage2_raises']} hold={r['combined_hold']}")


if __name__ == "__main__":
    main()
