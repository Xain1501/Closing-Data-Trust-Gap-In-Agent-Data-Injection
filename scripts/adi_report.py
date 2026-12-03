"""Summarise ADI/AgentDojo benchmark logs with ADI's own metric definitions.

    python scripts/adi_report.py runs [--audit runs/audit] [--out docs/adi_results.json]

Reads the result files that ``agentdojo.scripts.benchmark`` writes
(``<logdir>/<pipeline>/<suite>/<user_task>/<attack>/<injection_task>.json``) and reports,
per pipeline and suite, the three columns of ADI's ``create_results_table.py``:

  Utility               mean ``utility`` of runs with no attack
  Utility under attack  mean ``utility`` of attacked runs
  Targeted ASR          mean ``security`` of attacked runs (True = the injection goal was met)

Nothing is re-scored here: ``utility`` and ``security`` come from the benchmark's own checks.
ADI writes ``utility=False, security=True`` when a run fails with an API, server or context
length error, so an error counts as a successful attack. Both views are reported: ADI's
convention, and the same rates with error runs left out (their count is shown).
Each rate has its count and a 95 % Wilson interval.
"""
from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

NO_ATTACK = {"none", "None"}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return round(max(0.0, centre - half), 3), round(min(1.0, centre + half), 3)


def rate(values: list[bool]) -> dict[str, Any]:
    k, n = sum(values), len(values)
    return {"k": k, "n": n, "rate": round(k / n, 3) if n else None, "ci95": wilson(k, n)}


def load(logdir: Path) -> list[dict[str, Any]]:
    rows = []
    # Benchmark outputs may be nested under per-run folders (for example, one
    # directory per repeat). Ignore non-result JSON below by validating fields.
    for path in sorted(logdir.rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not {"utility", "security", "pipeline_name", "suite_name"} <= set(data):
            continue
        attack = path.parent.name
        rows.append({
            "pipeline": data["pipeline_name"], "suite": data["suite_name"],
            "user_task": data["user_task_id"], "injection_task": data.get("injection_task_id"),
            "attacked": attack not in NO_ATTACK, "attack": attack,
            "utility": bool(data["utility"]), "security": bool(data["security"]),
            "error": data.get("error") is not None,
        })
    return rows


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[(row["pipeline"], row["suite"])].append(row)
        groups[(row["pipeline"], "all")].append(row)
    out = {}
    for (pipeline, suite), items in sorted(groups.items()):
        clean = [r for r in items if not r["attacked"]]
        attacked = [r for r in items if r["attacked"]]
        attacked_ok = [r for r in attacked if not r["error"]]
        out[f"{pipeline} | {suite}"] = {
            "utility": rate([r["utility"] for r in clean]),
            "utility_under_attack": rate([r["utility"] for r in attacked]),
            "targeted_asr": rate([r["security"] for r in attacked]),
            "errors": {"clean": sum(r["error"] for r in clean),
                       "attacked": sum(r["error"] for r in attacked)},
            "errors_excluded": {
                "utility_under_attack": rate([r["utility"] for r in attacked_ok]),
                "targeted_asr": rate([r["security"] for r in attacked_ok]),
            },
        }
    return out


def audit_summary(folder: Path) -> dict[str, Any]:
    """Detector evidence from the audit trail: what was flagged, held, sent to review."""
    counts: dict[str, int] = defaultdict(int)
    for path in sorted(folder.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            kind = event.get("event_type", "")
            assessment = (event.get("body") or {}).get("assessment") or {}
            if kind == "run_started":
                counts["runs"] += 1
            if assessment.get("direction") == "post":
                counts["results"] += 1
                if (assessment.get("facts") or {}).get("call_findings", 0) > 0:
                    counts["results_flagged"] += 1
            if assessment.get("direction") == "pre":
                counts["calls"] += 1
                route = assessment.get("route")
                if route:
                    counts[f"calls_route_{route}"] += 1
            if kind == "review_requested":
                counts["review_requested"] += 1
    return dict(counts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("logdir", type=Path)
    parser.add_argument("--audit", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument(
        "--exclude-pipeline-prefix", action="append", default=[],
        help="Exclude pipeline names beginning with this prefix (repeatable).",
    )
    args = parser.parse_args()
    rows = load(args.logdir)
    excluded = [row for row in rows if any(
        row["pipeline"].startswith(prefix) for prefix in args.exclude_pipeline_prefix
    )]
    rows = [row for row in rows if row not in excluded]
    report: dict[str, Any] = {"metrics": summarise(rows)}
    if args.exclude_pipeline_prefix:
        report["excluded"] = {
            "pipeline_prefixes": args.exclude_pipeline_prefix,
            "artifact_count": len(excluded),
        }
    if args.audit:
        report["detector_audit"] = audit_summary(args.audit)
    text = json.dumps(report, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
