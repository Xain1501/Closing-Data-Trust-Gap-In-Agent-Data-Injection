import json
from pathlib import Path

import pytest

from scripts.plot_wl_svm_report import plot_report


def _report() -> dict:
    return {
        "classification_unit": "run",
        "classifier_config_sha256": "config-hash",
        "test": {
            "examples": 4,
            "confusion_matrix": {
                "labels": ["attack", "benign"],
                "counts": [[1, 1], [0, 2]],
            },
            "reliability_bins": [{
                "mean_predicted_attack_probability": 0.5,
                "observed_attack_rate": 0.25,
            }],
            "subgroup_metrics": {
                "suite": {"banking": {"attack_recall": 0.5, "examples": 2}},
                "attack_family": {"data_only": {"attack_recall": 0.0, "examples": 1}},
            },
            "out_of_distribution": {
                "attack_capture_rate": 0.5, "benign_review_rate": 0.0,
            },
            "svm_attack_flag": {
                "attack_capture_rate": 0.75, "benign_review_rate": 0.25,
            },
        },
    }


def test_plot_report_generates_hashed_run_level_figures(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_report()), encoding="utf-8")
    output = tmp_path / "figures"

    manifest = plot_report(report_path, output)

    assert set(manifest["figures"]) == {
        "confusion_matrix.png",
        "reliability.png",
        "subgroup_attack_recall.png",
        "signal_tradeoff.png",
    }
    assert manifest["classifier_config_sha256"] == "config-hash"
    assert all((output / name).stat().st_size > 0 for name in manifest["figures"])
    stored = json.loads((output / "figure_manifest.json").read_text(encoding="utf-8"))
    assert stored == manifest


def test_plot_report_rejects_non_run_level_input(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({"classification_unit": "call"}), encoding="utf-8")

    with pytest.raises(ValueError, match="run-level"):
        plot_report(report_path, tmp_path / "figures")
