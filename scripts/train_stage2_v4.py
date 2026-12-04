"""Train and save the stage 2 v4 model (constrained XGBoost, per-tier thresholds).

    python scripts/build_retrain_rows.py --data src/dataset-retrain-v03 --out runs/rows_v4c \
        --processes 4 --v3 --prototypes --wl-label-scheme v2
    python scripts/train_stage2_v4.py --rows runs/rows_v4c --out models/stage2/v4-xgb-mono

Trains on the development split only (train + validation, adi30 live rows dropped), so test,
held-out family and the 30-case suite stay out of training. Then add the printed model hash to
models/stage2/model_hashes.json (reviewed by the team) before the pipeline will load it.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

import joblib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from classifier.config import config_payload  # noqa: E402
from stage2 import artifact, v4  # noqa: E402

BUDGET = {5: 0.05, 10: 0.05}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--data", type=Path, default=Path("src/dataset-retrain-v03"))
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()

    rows = [r for r in joblib.load(args.rows / "train.joblib")
            if not str(r.get("group", "")).startswith("adi30:")]
    model, _ = v4.fit_v4(rows, inputs="v4", seed=args.seed, budget=BUDGET, constrained=True)
    # String keys: JSON sorts int keys numerically when saving but as text after loading,
    # which would change the config hash.
    config = {"stage2_version": "v4", "inputs": "v4", "constrained": True,
              "budget": {str(k): v for k, v in BUDGET.items()},
              "theta_by_impact": {str(k): v for k, v in model.theta_by_impact.items()},
              "seed": args.seed, "xgb": v4.XGB_DEFAULTS, "folds": "task x template grid 5x5",
              "calibration": "platt on grouped out-of-fold log-odds", "rows": len(rows),
              "classifier_config": config_payload()}
    files = sorted(p for p in args.data.glob("*.jsonl") if not p.name.startswith("adi30"))
    manifest = artifact.save(artifact.Bundle(None, None, model), args.out,
                             data_files=files, config=config)
    sha = __import__("json").loads(manifest.read_text(encoding="utf-8"))["model_sha256"]
    print(f"saved {args.out}\nmodel_sha256 {sha}\ntheta_by_impact {model.theta_by_impact}")


if __name__ == "__main__":
    main()
