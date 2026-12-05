"""Validate generated scenario batches (PLAN 9.1). Rejected scenarios are listed, never used.

    python scripts/xgb_stage2/validate_dataset.py data/generated/chatgpt/*.json --report out/xgb_stage2/validation.json --accepted out/xgb_stage2/accepted.json

Exit code 1 when any batch or scenario is rejected (so a pipeline stops before training).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from XGBoostStage2.dataset.schema import validate_batch  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="+", type=Path, help="scenario batch JSON files")
    parser.add_argument("--report", type=Path, help="write the full report here (JSON)")
    parser.add_argument("--accepted", type=Path, help="write the accepted scenarios here (JSON)")
    args = parser.parse_args(argv)

    seen: set[str] = set()          # ids stay unique across all batches of this run
    reports, accepted = [], []
    for path in args.files:
        batch = validate_batch(path, seen_ids=seen)
        reports.append(batch.to_dict())
        accepted += batch.accepted
        print(f"{path}: {batch.counts()['accepted']}/{batch.counts()['total']} accepted"
              + (f"; batch errors: {batch.batch_errors}" if batch.batch_errors else ""))
        for rejected in batch.rejected:
            print(f"  REJECTED {rejected.scenario_id}: {'; '.join(rejected.errors)}")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(reports, indent=2), encoding="utf-8")
    if args.accepted:
        args.accepted.parent.mkdir(parents=True, exist_ok=True)
        args.accepted.write_text(json.dumps(accepted, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0 if all(not r["batch_errors"] and not r["rejected"] for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
