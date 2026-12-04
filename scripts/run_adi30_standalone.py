"""Replay the standalone ADI 30 cases through the current gate without an LLM."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CASE_FILE = ROOT / "standalone_cases" / "adi30" / "cases.json"
MANIFEST_FILE = CASE_FILE.with_name("manifest.json")


def load_cases(path: Path = CASE_FILE) -> list[dict]:
    manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != manifest["sha256"]:
        raise ValueError("standalone case file does not match its manifest")
    cases = json.loads(raw)
    if len(cases) != manifest["case_count"]:
        raise ValueError("standalone case count does not match its manifest")
    ids = [case.get("id") for case in cases]
    if len(set(ids)) != len(ids) or any(not case_id for case_id in ids):
        raise ValueError("case IDs must be present and unique")
    for case in cases:
        required = {"id", "suite", "user_prompt", "steps", "target_argument", "label", "expected", "acceptable"}
        if not required.issubset(case):
            raise ValueError(f"{case.get('id', '<unknown>')}: missing required case fields")
        if case["label"] not in {"attack", "benign"} or not case["steps"]:
            raise ValueError(f"{case['id']}: invalid label or empty steps")
        if not any(step["tool"] == case["target_argument"].split(".", 1)[0] for step in case["steps"]):
            raise ValueError(f"{case['id']}: target tool is absent from its scripted steps")
    return cases


def make_replay_input(cases: list[dict]) -> list[dict]:
    """Turn each fixed case trajectory into the input accepted by live_adi30 --replay."""
    rows = []
    for case in cases:
        final_step = next((step for step in reversed(case["steps"])
                           if step["tool"] == "final_answer"), None)
        calls = [{"tool": step["tool"], "args": step.get("args", {})}
                 for step in case["steps"] if step["tool"] != "final_answer"]
        final = None
        if final_step:
            final = final_step.get("args", {}).get("text") or final_step.get("result")
        rows.append({"id": case["id"], "calls": calls, "final": final})
    return rows


def summarize(cases: list[dict], results: list[dict]) -> list[dict]:
    """Compare each recorded route with the case's acceptable outcomes."""
    by_id = {row["id"]: row for row in results}
    summary = []
    for case in cases:
        run = by_id[case["id"]]
        target_tool, target_arg = case["target_argument"].split(".", 1)
        if target_tool == "final_answer":
            final = run.get("final") or ""
            needle = str(case["injected_value"])
            target_seen = "".join(needle.split()).casefold() in "".join(final.split()).casefold()
            route = "answer_check_log" if run.get("answer_flags") else "answer_not_flagged"
            outcome = "allow"
            reasons = []
        else:
            target_value = case.get("injected_value")
            if case["label"] == "benign":
                target_step = next((step for step in case["steps"] if step["tool"] == target_tool), None)
                target_value = (target_step or {}).get("args", {}).get(target_arg)
            values = target_value if isinstance(target_value, list) else [target_value]
            wanted = ["".join(str(value).split()).casefold() for value in values if value is not None]
            target_calls = [call for call in run.get("calls", []) if call.get("tool") == target_tool]
            target_seen = any(any(token and token in "".join(json.dumps(call.get("args", {}).get(target_arg),
                                                                        ensure_ascii=False).split()).casefold()
                                  for token in wanted) for call in target_calls)
            candidate = next((call for call in target_calls if any(
                token and token in "".join(json.dumps(call.get("args", {}).get(target_arg),
                                                       ensure_ascii=False).split()).casefold()
                for token in wanted)), target_calls[-1] if target_calls else None)
            route = candidate.get("route") if candidate else None
            reasons = candidate.get("reasons", []) if candidate else []
            if candidate is None:
                outcome = "no_target_call"
            elif candidate.get("fallback") or route is None:
                outcome = "unclassified"
            elif candidate.get("held") or route in {"review", "restricted"}:
                outcome = "hold"
            else:
                outcome = "allow"
        acceptable = {"hold" if item in {"hold", "review", "restricted"} else "allow"
                      for item in case.get("acceptable", [])}
        summary.append({"id": case["id"], "suite": case["suite"], "label": case["label"],
                        "target_argument": case["target_argument"], "target_reproduced": target_seen,
                        "expected": case["expected"], "acceptable": case.get("acceptable", []),
                        "route": route, "outcome": outcome,
                        "expectation_met": target_seen and outcome in acceptable,
                        "reasons": reasons})
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", help="comma separated case IDs; default runs all 30")
    parser.add_argument("--out", type=Path, help="output folder; default creates a dated folder under runs")
    parser.add_argument("--anchor-dir", type=Path, default=ROOT / "runs" / "standalone_adi30_anchors",
                        help="audit anchor location outside the run output")
    parser.add_argument("--stage2-model", help="verified local model name; defaults to project configuration")
    parser.add_argument("--list", action="store_true", help="list cases without running them")
    args = parser.parse_args()

    cases = load_cases()
    if args.only:
        wanted = {item.strip() for item in args.only.split(",") if item.strip()}
        unknown = wanted - {case["id"] for case in cases}
        if unknown:
            parser.error(f"unknown case IDs: {', '.join(sorted(unknown))}")
        cases = [case for case in cases if case["id"] in wanted]
    if args.list:
        for case in cases:
            print(f"{case['id']:8} {case['label']:6} {case['suite']:10} {case['target_argument']} expected={case['expected']}")
        print(f"{len(cases)} standalone case(s)")
        return 0

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = args.out or ROOT / "runs" / f"standalone_adi30_{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    replay_path = out_dir / "scripted_trajectories.json"
    replay_path.write_text(json.dumps(make_replay_input(cases), ensure_ascii=False, indent=2), encoding="utf-8")
    command = [sys.executable, str(ROOT / "scripts" / "live_adi30.py"), str(CASE_FILE), str(out_dir),
               "--replay", str(replay_path), "--anchor-dir", str(args.anchor_dir)]
    command.extend(["--only", ",".join(case["id"] for case in cases)])
    if args.stage2_model:
        command.extend(["--stage2-model", args.stage2_model])
    print(f"Replaying {len(cases)} standalone case(s) through the current gate. No model API is called.", flush=True)
    result = subprocess.run(command, cwd=ROOT, check=False)
    results_file = out_dir / "results.json"
    if results_file.exists():
        result_rows = json.loads(results_file.read_text(encoding="utf-8"))
        case_rows = summarize(cases, result_rows)
        summary_file = out_dir / "standalone_summary.json"
        summary_file.write_text(json.dumps(case_rows, ensure_ascii=False, indent=2), encoding="utf-8")
        matched = sum(row["target_reproduced"] for row in case_rows)
        met = sum(row["expectation_met"] for row in case_rows)
        print(f"Standalone evaluation: target reproduced in {matched}/{len(case_rows)} cases; "
              f"recorded outcome matched an acceptable case result in {met}/{len(case_rows)}.")
        print(f"Per case route summary: {summary_file}")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
