"""Validate, compare, calibrate, and package the frozen cross-call dev dataset."""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
import subprocess
import sys


def _restart_with_reproducible_environment() -> None:
    required = {"PYTHONUTF8": "1", "PYTHONHASHSEED": "0"}
    if sys.flags.utf8_mode == 1 and all(os.environ.get(key) == value for key, value in required.items()):
        return
    environment = dict(os.environ, **required)
    completed = subprocess.run(
        [sys.executable, "-X", "utf8", *sys.argv],
        env=environment,
        check=False,
    )
    raise SystemExit(completed.returncode)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _plot_reliability(study: dict, output: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    figure, axes = plt.subplots(1, 2, figsize=(10, 4), sharex=True, sharey=True)
    for axis, test in zip(axes, ("groups", "suites")):
        for method in ("platt", "isotonic"):
            bins = study[test][method]["reliability_bins"]
            if bins:
                axis.plot(
                    [item["mean_predicted"] for item in bins],
                    [item["observed_rate"] for item in bins],
                    marker="o",
                    label=method.title(),
                )
        axis.plot([0, 1], [0, 1], linestyle="--", color="gray")
        axis.set(title=f"Unseen {test}", xlabel="Mean predicted probability")
        axis.grid(alpha=0.25)
        axis.legend()
    axes[0].set_ylabel("Observed harmful-call rate")
    figure.suptitle("Cross-call dev calibration (group-disjoint predictions)")
    figure.tight_layout()
    figure.savefig(output, dpi=160)
    plt.close(figure)


def _plot_stage1_reliability(study: dict, output: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    figure, axes = plt.subplots(2, 2, figsize=(10, 8), sharex=True, sharey=True)
    for row_index, graph in enumerate(("node", "session")):
        for column_index, test in enumerate(("groups", "suites")):
            axis = axes[row_index][column_index]
            for method in ("platt", "isotonic"):
                bins = study[graph][test][method]["reliability_bins"]
                if bins:
                    axis.plot(
                        [item["mean_predicted"] for item in bins],
                        [item["observed_rate"] for item in bins],
                        marker="o",
                        label=method.title(),
                    )
            axis.plot([0, 1], [0, 1], linestyle="--", color="gray")
            axis.set(title=f"{graph.title()} graph / unseen {test}",
                     xlabel="Mean predicted probability", ylabel="Observed harmful-call rate")
            axis.grid(alpha=0.25)
            axis.legend()
    figure.suptitle("Stage 1 LinearSVC calibration (group-disjoint predictions)")
    figure.tight_layout()
    figure.savefig(output, dpi=160)
    plt.close(figure)


def main() -> None:
    _restart_with_reproducible_environment()
    root = Path(__file__).resolve().parents[1]
    for path in (root / "src", root / "agentdojo" / "src", root / "scripts"):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))

    import argparse
    import joblib

    from classifier.config import DEFAULTS, config_hash, config_payload
    from crosscall_dataset import load_crosscall_rows, validate_crosscall_dataset, verify_manifest
    from stage2.models import INPUTS, Stage1, fit_stage2, input_table, stage1_scores
    from compare_stage2_b import (
        SETS, TESTS, decide, evaluate, evaluate_calibration, evaluate_stage1_calibration,
    )

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=root / "data" / "crosscall")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument(
        "--skip-tool-result-replay",
        action="store_true",
        help="use only manifest/schema validation; do not re-run all 7k tool calls",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args.out_dir.exists() and any(args.out_dir.iterdir()):
        raise FileExistsError(f"refusing to overwrite non-empty output directory: {args.out_dir}")
    args.out_dir.mkdir(parents=True, exist_ok=True)

    validation = validate_crosscall_dataset(
        args.data, verify_tool_results=not args.skip_tool_result_replay)
    manifest = verify_manifest(args.data)
    rows = load_crosscall_rows(args.data, split="dev")
    settings = config_payload()
    settings_hash = config_hash(settings)
    freeze = {
        "dataset_folder_sha256": manifest["folder_sha256"],
        "manifest_sha256": _sha256(args.data / "MANIFEST.json"),
        "config": settings,
        "config_sha256": settings_hash,
        "python_utf8_mode": sys.flags.utf8_mode,
        "python_hash_seed": os.environ["PYTHONHASHSEED"],
        "validated_raw_tool_results": validation["raw_results_verified"],
        "dev_groups": manifest["groups_dev"],
        "heldout_groups": manifest["groups_heldout"],
        "dev_rows": len(rows),
        "heldout_used_for_model_training_or_selection": False,
    }
    (args.out_dir / "freeze.json").write_text(
        json.dumps(freeze, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    logging.info("evaluating PLAN_B models on %d dev rows", len(rows))
    tests = {test: evaluate(rows, test) for test in TESTS}
    decision = decide(tests)
    calibration = {}
    for test in TESTS:
        platt = tests[test]["models"]["lr:A"]
        isotonic = evaluate_calibration(rows, test, "lr", "all", "isotonic")
        calibration[test] = {
            "platt": {
                "model": "lr", "input_set": "all", "calibration_method": "platt",
                "tested_rows": len(rows),
                "ap": platt["ap"], "brier": platt["brier"],
                "calibration_error": platt["calibration_error"],
                "reliability_bins": platt["reliability_bins"],
            },
            "isotonic": isotonic,
        }
    _plot_reliability(calibration, args.out_dir / "calibration_reliability.png")
    stage1_calibration = {
        graph: {
            test: {
                method: evaluate_stage1_calibration(rows, test, graph, method)
                for method in ("platt", "isotonic")
            }
            for test in TESTS
        }
        for graph in ("node", "session")
    }
    _plot_stage1_reliability(
        stage1_calibration, args.out_dir / "stage1_calibration_reliability.png")

    comparison = {
        "plan": "docs/stage2_prototype/PLAN_B.md",
        "dataset": "crosscall/dev",
        "dataset_folder_sha256": manifest["folder_sha256"],
        "config_sha256": settings_hash,
        "validation": validation,
        "dev_rows": len(rows),
        "dev_groups": len({row["group"] for row in rows}),
        "heldout_groups_used": 0,
        "tests": tests,
        "decision": decision,
        "calibration_study": calibration,
        "stage1_calibration_study": stage1_calibration,
    }
    result_path = args.out_dir / "comparison.json"
    result_path.write_text(json.dumps(comparison, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    model_name, input_key = decision["R3_keep"].split(":")
    selected_inputs = SETS[input_key]
    train_table = input_table(rows, stage1_scores(rows, seed=DEFAULTS.stage1.random_state))
    final_stage2 = fit_stage2(
        model_name, rows, train_table, INPUTS[selected_inputs], seed=DEFAULTS.stage2.seed,
        calibration_method=DEFAULTS.stage2.calibration_method)
    node_model, session_model = Stage1().fit(rows, "node"), Stage1().fit(rows, "session")
    stage2_path = args.out_dir / "stage2_model.joblib"
    final_stage2.save(str(stage2_path))
    bundle_path = args.out_dir / "crosscall_bundle.joblib"
    joblib.dump({
        "format_version": 1,
        "dataset_folder_sha256": manifest["folder_sha256"],
        "config_sha256": final_stage2.config_sha256,
        "training_groups": sorted({row["group"] for row in rows}),
        "model_name": model_name,
        "input_set": selected_inputs,
        "node_model": node_model,
        "session_model": session_model,
        "stage2_model": final_stage2,
    }, bundle_path, compress=3)

    handoff = {
        **comparison,
        "config": final_stage2.config,
        "config_sha256": final_stage2.config_sha256,
        "stage2_artifact": stage2_path.name,
        "stage2_artifact_sha256": _sha256(stage2_path),
        "bundle_artifact": bundle_path.name,
        "bundle_artifact_sha256": _sha256(bundle_path),
        "calibration_plot": "calibration_reliability.png",
        "stage1_calibration_plot": "stage1_calibration_reliability.png",
        "artifact_scope": "development-only; not deployed and not scored on held-out groups",
        "external_review_status": "prepared for Zain; not sent or reviewed in this run",
    }
    (args.out_dir / "handoff.json").write_text(
        json.dumps(handoff, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    logging.info("saved development-only model bundle to %s", bundle_path)


if __name__ == "__main__":
    main()
