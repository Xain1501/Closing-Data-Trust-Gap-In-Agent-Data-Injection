"""Replay runs and write WL training rows for every response field.

    python scripts/wl_stage/build_response_rows.py runs.jsonl --out response_rows.jsonl
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from wl_stage.dataset import build_response_rows, write_rows  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("runs", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    from XGBoostStage2.dataset.replay import replay_run
    from XGBoostStage2.dataset.rows import iter_run_specs
    rows = build_response_rows(replay_run(spec) for spec in iter_run_specs(args.runs))
    write_rows(rows, args.out)
    stats = Counter((r.split, r.role, r.label) for r in rows)
    print(json.dumps({"rows": len(rows), "empty_graphs": sum(r.graph is None for r in rows),
                      "by_split_role_label": {f"{k[0]}/{k[1]}/{k[2]}": v for k, v in sorted(stats.items())}},
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
