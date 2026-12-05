"""Train Stage 2 on the development rows and save an artifact (PLAN 8, 12).

    python scripts/xgb_stage2/train.py out/xgb_stage2/rows.jsonl --name v0-prov --root models/xgboost_stage2

Uses only split=dev, role=train rows. The held-out split is never read here. A model trained
on provisional rows is saved with provisional=true and can not be registered.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from pipeline.gate_policy import POLICY_VERSION, policy_sha256  # noqa: E402
from XGBoostStage2 import DEFAULT, artifact  # noqa: E402
from XGBoostStage2.dataset.rows import fit_rowset, read_rows  # noqa: E402


def _commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                             cwd=ROOT, timeout=10)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rows", type=Path)
    parser.add_argument("--name", required=True, help="artifact name (a directory under --root)")
    parser.add_argument("--root", type=Path, default=ROOT / "models" / "xgboost_stage2")
    parser.add_argument("--tiny-grid", action="store_true", help="one small setting (smoke runs)")
    parser.add_argument("--folds", type=int, help="override n_folds (small datasets)")
    args = parser.parse_args(argv)

    rowset = read_rows(args.rows)
    train = rowset.select(split="dev", role="train")
    if not train:
        print("no development training rows")
        return 1
    config = DEFAULT
    if rowset.provisional:
        # The model was trained against the running (policy-6) gate: pin that version so the
        # loader and the judge agree. A policy-7 model pins DEFAULT.expected_policy_version.
        config = replace(config, expected_policy_version=POLICY_VERSION)
    if args.tiny_grid:
        config = replace(config, grid_max_depth=(2,), grid_n_estimators=(20,),
                         grid_learning_rate=(0.3,), grid_min_child_weight=(1,))
    if args.folds:
        config = replace(config, n_folds=args.folds)
    fitted = fit_rowset(train, config)
    manifest = artifact.save(
        fitted, args.root / args.name, name=args.name, config=config,
        data_sha256=rowset.data_sha256, policy_version=POLICY_VERSION,
        policy_sha256=policy_sha256(), git_commit=_commit(), provisional=rowset.provisional,
        metrics=fitted.report)
    print(json.dumps({"name": args.name, "model_sha256": manifest["model_sha256"],
                      "provisional": manifest["provisional"],
                      "thresholds": manifest["thresholds"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
