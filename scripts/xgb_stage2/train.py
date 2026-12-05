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
    parser.add_argument("--wl-name", default="wl-svm",
                        help="name of the WL stage model saved next to this one (models/wl_svm)")
    parser.add_argument("--wl-responses", type=Path, default=None,
                        help="response rows (scripts/wl_stage/build_response_rows.py): the WL "
                             "stage model then scores responses too")
    parser.add_argument("--wl-root", type=Path, default=None,
                        help="default: <root>/../wl_svm, where the pipeline looks for it")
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
    wl_extra = None
    if args.wl_responses:
        from wl_stage.dataset import read_rows as read_responses
        resp = [r for r in read_responses(args.wl_responses) if r.split == "dev" and r.role == "train"]
        wl_extra = ([r.graph for r in resp], [r.label for r in resp], [r.scenario_id for r in resp])
        print(f"WL also trained on {len(resp)} development response fields")
    fitted = fit_rowset(train, config, wl_extra=wl_extra)
    wl_pin = None
    if fitted.wl is not None:
        # The WL-SVM fitted on all training rows becomes the WL stage's own model; Stage 2
        # pins its hash. Register both (scripts/wl_stage/register.py, then register.py).
        from wl_stage import artifact as wl_artifact
        wl_root = args.wl_root or args.root.parent / "wl_svm"
        wl_manifest = wl_artifact.save(
            fitted.wl.plain(), wl_root / args.wl_name, name=args.wl_name,
            data_sha256=rowset.data_sha256, policy_version=POLICY_VERSION,
            git_commit=_commit(), provisional=rowset.provisional, trained_by="xgboost-stage2")
        wl_pin = {"name": args.wl_name, "sha256": wl_manifest["model_sha256"]}
    manifest = artifact.save(
        fitted, args.root / args.name, name=args.name, config=config,
        data_sha256=rowset.data_sha256, policy_version=POLICY_VERSION,
        policy_sha256=policy_sha256(), git_commit=_commit(), provisional=rowset.provisional,
        metrics=fitted.report, wl_model=wl_pin)
    print(json.dumps({"name": args.name, "model_sha256": manifest["model_sha256"],
                      "wl_model": wl_pin,
                      "provisional": manifest["provisional"],
                      "thresholds": manifest["thresholds"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
