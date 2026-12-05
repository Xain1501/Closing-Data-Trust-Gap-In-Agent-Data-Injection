"""Evaluate Stage 2 on rows (PLAN 10): value added over the gate, AUROC/PR/Brier, per family.

    # development: grouped cross-validation (the held-out data is not touched)
    python scripts/xgb_stage2/evaluate.py out/xgb_stage2/rows.jsonl --split dev
    # held-out: opened ONCE, after the owner approves the development results
    python scripts/xgb_stage2/evaluate.py rows.jsonl --split heldout --open-heldout --artifact v0-prov --root models/xgboost_stage2 --registry hashes.json

Control families are reported separately and never scored as targets.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from pipeline.gate_policy import POLICY_VERSION  # noqa: E402
from XGBoostStage2 import DEFAULT, artifact  # noqa: E402
from XGBoostStage2.dataset.rows import (  # noqa: E402
    cv_probabilities, evaluate_probabilities, fit_rowset, read_rows, score_rows,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rows", type=Path)
    parser.add_argument("--split", choices=("dev", "heldout"), default="dev")
    parser.add_argument("--open-heldout", action="store_true",
                        help="required for --split heldout (the held-out split opens once)")
    parser.add_argument("--artifact", help="artifact name (required for heldout)")
    parser.add_argument("--root", type=Path, default=ROOT / "models" / "xgboost_stage2")
    parser.add_argument("--registry", type=Path, default=artifact.DEFAULT_REGISTRY)
    parser.add_argument("--allow-provisional", action="store_true")
    parser.add_argument("--tiny-grid", action="store_true")
    parser.add_argument("--folds", type=int)
    args = parser.parse_args(argv)

    rowset = read_rows(args.rows)
    config = replace(DEFAULT, expected_policy_version=POLICY_VERSION) if rowset.provisional else DEFAULT
    if args.tiny_grid:
        config = replace(config, grid_max_depth=(2,), grid_n_estimators=(20,),
                         grid_learning_rate=(0.3,), grid_min_child_weight=(1,))
    if args.folds:
        config = replace(config, n_folds=args.folds)

    if args.split == "heldout":
        if not args.open_heldout or not args.artifact:
            print("held-out needs --open-heldout and --artifact")
            return 1
        loaded = artifact.load(args.artifact, args.root, args.registry, config,
                               allow_provisional=args.allow_provisional)
        rows = rowset.select(split="heldout", role="train")
        report = evaluate_probabilities(rows, score_rows(loaded.fitted, rows), loaded.thresholds, config)
    else:
        rows = rowset.select(split="dev", role="train")
        report = evaluate_probabilities(rows, cv_probabilities(rows, config),
                                        fit_rowset(rows, config).thresholds, config)
    controls = rowset.select(split=args.split, role="control")
    report["controls"] = {"rows": len(controls),
                          "note": "reported only; control families are never training targets"}
    report["provisional"] = rowset.provisional
    print(json.dumps(report, indent=2, default=float))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
