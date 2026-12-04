"""Stage 2 feature rows and WL graph labels for a fixed set of recorded runs (gate-policy-7
invariance check). Used by tests/stage2/test_gp7_stage2_wl_invariance.py and by
gp7_work/tools/make_stage2_golden.py, which wrote the golden file at tag step-0c."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CASES = sorted((ROOT / "data" / "crosscall" / "dev").glob("*.json"))[::56]   # 20 fixed runs
GOLDEN = Path(__file__).with_name("stage2_wl_golden.json")


def rows() -> dict[str, list[dict]]:
    from stage2.datasets import Step, replay

    out = {}
    for path in CASES:
        case = json.loads(path.read_text(encoding="utf-8"))
        steps = [Step(s["tool"], s.get("args") or {}, s.get("result"), s.get("batch")) for s in case["steps"]]
        per_call = []
        for index in range(len(steps)):
            row = replay(case["suite"], case["user_prompt"], steps, index)
            # Model inputs and WL labels only: the gate's own level / route are not Stage 2 inputs.
            per_call.append({key: row[key] for key in ("tool", "impact", "features", "node", "session",
                                                       "trace_graph", "trace")})
        out[path.name] = per_call
    return json.loads(json.dumps(out, sort_keys=True))
