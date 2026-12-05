"""Replay run specs through the real gate and build feature rows (PLAN 9.5, 9.6).

    python scripts/xgb_stage2/build_rows.py out/xgb_stage2/runs.jsonl --out out/xgb_stage2/rows.jsonl --data-sha <sha256 of the scenario files>

Rows are PROVISIONAL (policy-6 adapter) until policy 7 is merged; the file says so.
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

from XGBoostStage2.dataset.replay import replay_run  # noqa: E402
from XGBoostStage2.dataset.rows import (  # noqa: E402
    build_rowset, data_sha256, iter_run_specs, write_rows,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("runs", type=Path, help="runs JSONL from build_runs.py")
    parser.add_argument("--out", type=Path, required=True, help="rows JSONL to write")
    parser.add_argument("--scenario-files", type=Path, nargs="*", default=[],
                        help="scenario files whose sha256 is recorded as data_sha256")
    parser.add_argument("--data-sha", default="", help="explicit data_sha256 (overrides the files)")
    args = parser.parse_args(argv)

    sha = args.data_sha or (data_sha256(args.scenario_files) if args.scenario_files else "")
    rowset = build_rowset((replay_run(spec) for spec in iter_run_specs(args.runs)), data_sha=sha)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    write_rows(rowset, args.out)
    print(json.dumps({"rows": len(rowset.rows), "provisional": rowset.provisional,
                      "dev": len(rowset.select(split="dev")),
                      "heldout": len(rowset.select(split="heldout")),
                      "stats": rowset.stats.to_dict()}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
