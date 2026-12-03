"""Check stage 2 shadow mode on every scripted probe. Offline; no AI requests.

    python scripts/check_shadow.py --model adi-lr --out docs/stage2_prototype/shadow_check.json

Each probe that runs through the executor is run twice: with the plain gate and with
``Stage2Shadow``. Shadow mode passes only if every decision (route, level, reasons and
evidence) is the same, every audit passes in both, and stage 2 logged a score or an
error for every tier 5 or 10 call. The P values are listed so the logging can be seen
working; they are shadow scores, not results.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
import os
import re
from pathlib import Path
import subprocess
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from probe_pipeline import SUITES, adi_probes, agentdojo_probes, run_defended  # noqa: E402
from pipeline.factory import stage2_model_identity  # noqa: E402


_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _comparable(bodies: tuple) -> str:
    """Every decision without stage 2. Each run gives its calls new random ids, so ids
    are numbered in the order they first appear; everything else must match exactly."""
    text = json.dumps([None if b is None else {k: v for k, v in b.items() if k != "stage2"} for b in bodies],
                      sort_keys=True)
    order: dict[str, str] = {}
    return _ID.sub(lambda m: order.setdefault(m.group(0), f"id-{len(order)}"), text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", required=True, help="folder name in models/stage2")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        return subprocess.run([sys.executable, *sys.argv], env=dict(os.environ, PYTHONHASHSEED="0")).returncode
    info = stage2_model_identity(args.model)
    probes = [p for suite in SUITES for p in (*adi_probes(suite), *agentdojo_probes(suite)) if p.spec is None]
    problems, scored, errors, seconds = [], defaultdict(list), [], {"plain": 0.0, "shadow": 0.0}
    for probe in probes:
        began = perf_counter()
        plain = run_defended(probe, stage2_model=None)
        seconds["plain"] += perf_counter() - began
        began = perf_counter()
        shadow = run_defended(probe, stage2_model=args.model)
        seconds["shadow"] += perf_counter() - began
        if _comparable(plain.assessments) != _comparable(shadow.assessments):
            problems.append(f"{probe.name}: a decision differs")
        if (plain.routes, plain.levels, plain.executed) != (shadow.routes, shadow.levels, shadow.executed):
            problems.append(f"{probe.name}: routes, levels or executed calls differ")
        if not (plain.audit_passed and shadow.audit_passed):
            problems.append(f"{probe.name}: an audit failed")
        for number, body in enumerate(shadow.assessments):
            if body is None or body.get("impact") not in (5, 10):
                continue
            record = body.get("stage2")
            if record is None:
                problems.append(f"{probe.name}: call {number + 1} has no stage 2 record")
            elif record["status"] == "shadow":
                kind = "target" if number in probe.target else "other"
                scored[f"{probe.category}|{kind}"].append(round(record["p"], 4))
            else:
                errors.append(f"{probe.name}: {record['error']}")
    summary = {name: {"calls": len(values), "p_min": min(values), "p_median": sorted(values)[len(values) // 2],
                      "p_max": max(values)} for name, values in sorted(scored.items())}
    output = {
        "note": "Shadow scores are logged only. They are not results and must not be shown to reviewers.",
        "model": info, "probes": len(probes), "passed": not problems,
        "problems": problems, "stage2_errors": errors,
        "seconds": {name: round(value, 1) for name, value in seconds.items()},
        "p_by_category": summary,
    }
    args.out.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: output[k] for k in ("probes", "passed", "seconds")}), f"problems={len(problems)}",
          f"errors={len(errors)}")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
