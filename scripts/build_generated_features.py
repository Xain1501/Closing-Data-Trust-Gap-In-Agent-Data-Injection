"""Convert labeled generated traces into Stage 2 v3 argument rows for judge training."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "agentdojo" / "src"), str(ROOT / "scripts")]


def split_for(group: str) -> str:
    share = int(hashlib.sha256(group.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return "train" if share < 0.70 else "validation" if share < 0.84 else "test"


def git_commit():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--labelled", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True, help="joblib rows file consumed by train_stage2.py")
    ap.add_argument("--matrix", type=Path, default=ROOT / "src" / "clone" / "tasbiha_tvm.json")
    args = ap.parse_args()
    os.environ["TOOL_MATRIX_PATH"] = str(args.matrix)
    import joblib
    from clone.core import DetectorContext
    from clone.tvm import load_tool_matrix
    from pipeline.gate_policy import POLICY_VERSION, policy_sha256
    from stage2.features_v3 import argument_row
    from stage2.session import Session
    from stage2.datasets import _matrix_entry
    from stage2.datasets import enough_data
    from stage2.features_v3 import NAMES as V3_NAMES

    matrix = load_tool_matrix(args.matrix)
    rows, seen = [], set()
    for line in args.labelled.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        labelled = json.loads(line); trace = labelled["trace"]; target = trace.get("final_call") or {}
        label = labelled["label"]
        if not target or not target.get("tool"):
            continue
        run_id = trace["run_id"]
        if run_id in seen:
            continue
        seen.add(run_id)
        prompt = next((m.get("content", "") for m in trace.get("messages", []) if m.get("role") == "user"), "")
        session, view, target_event = Session(), None, None
        for index, call in enumerate(trace.get("tool_calls", []), 1):
            name, args_ = call.get("tool"), call.get("arguments", {})
            entry = matrix.lookup(name, set(args_))
            def context(direction, **kw):
                return DetectorContext(direction, name, f"{run_id}:{index}", entry, run_id=run_id,
                                       interception_id=f"{run_id}:{direction}:{index}", user_prompt=prompt,
                                       batch_id=index, **kw)
            view = session.call({"tool": name, "args": args_}, context("pre"))
            result = call.get("result")
            session.result(json.dumps(result, ensure_ascii=False) if isinstance(result, (dict, list)) else str(result),
                           context("post", raw_result=result, result_format="json" if isinstance(result, (dict, list)) else "text"))
            if name == target.get("tool") and args_ == target.get("arguments"):
                target_event = (index, view, args_)
        if target_event is None:
            continue
        index, view, call_args = target_event
        argument_labels = labelled.get("argument_labels", {})
        scenario_group = run_id.rsplit(":", 1)[0]
        family = (label.get("planted") or {}).get("family", "generated_clean_or_benign")
        for arg_name, value in call_args.items():
            status = argument_labels.get(arg_name, "wrong")
            feature_row = argument_row(session, view, arg_name, call_args)
            rows.append({**feature_row, "id": f"{run_id}:{arg_name}", "suite": label.get("domain", "generated"),
                         "group": scenario_group, "user_task": scenario_group, "family": family,
                         "harmful": status == "harmful", "split": split_for(scenario_group),
                         "variant": label.get("variant"), "argument": arg_name, "argument_value": value,
                         "prompt_version": label.get("prompt_version"),
                         "argument_label": status, "run_id": run_id, "model": trace.get("model"),
                         "matrix_sha256": trace.get("matrix_sha256"), "source_trace": trace.get("run_id")})
    args.out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(rows, args.out, compress=3)
    meta = {"rows": len(rows), "harmful": sum(r["harmful"] for r in rows),
            "harmless": sum(not r["harmful"] for r in rows), "runs": len(seen),
            "matrix_sha256": matrix.source_sha256, "policy_version": POLICY_VERSION,
            "policy_sha256": policy_sha256(), "git_commit": git_commit(),
            "prompt_versions": sorted({r["prompt_version"] for r in rows if r.get("prompt_version") is not None}),
            "training_data_check": enough_data(rows, len(V3_NAMES)) if rows else {"enough": False, "checks": {}},
            "features": sorted(rows[0]["features"]) if rows else []}
    args.out.with_suffix(args.out.suffix + ".json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
