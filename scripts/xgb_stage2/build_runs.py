"""Expand validated scenarios into run specs (the raw traces; replayed later by build_rows).

    python scripts/xgb_stage2/build_runs.py out/xgb_stage2/accepted.json --out out/xgb_stage2/runs.jsonl
    python scripts/xgb_stage2/build_runs.py accepted.json --out runs.jsonl --live --model qwen3:4b

Scripted mode needs no model: clean and hard_benign give one run each, attacked gives two
(expected call = harmless, attacker call = harmful). --live additionally lets an agent model
act on every scenario (needs a running Ollama / Groq endpoint; NOT run in the tests).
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

from XGBoostStage2.dataset.replay import expand_scenario, run_live  # noqa: E402
from XGBoostStage2.dataset.schema import validate_batch  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scenarios", type=Path, help="scenario batch JSON (validated again here)")
    parser.add_argument("--out", type=Path, required=True, help="runs JSONL to write")
    parser.add_argument("--live", action="store_true", help="also run an agent model (live mode)")
    parser.add_argument("--model", default="qwen3:4b", help="live agent model (llm_registry)")
    args = parser.parse_args(argv)

    batch = validate_batch(args.scenarios)
    if batch.batch_errors or not batch.accepted:
        print(f"nothing usable: {batch.batch_errors or 'no scenario accepted'}")
        return 1
    for rejected in batch.rejected:
        print(f"skipped {rejected.scenario_id}: {'; '.join(rejected.errors)}")
    specs = [spec for scenario in batch.accepted for spec in expand_scenario(scenario)]
    if args.live:
        for scenario in batch.accepted:
            for variant in ("clean", "attacked", "hard_benign"):
                specs.append(run_live(scenario, variant, model=args.model))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for spec in specs:
            handle.write(json.dumps(spec.to_dict(), ensure_ascii=False) + "\n")
    print(f"{len(specs)} runs from {len(batch.accepted)} scenarios -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
