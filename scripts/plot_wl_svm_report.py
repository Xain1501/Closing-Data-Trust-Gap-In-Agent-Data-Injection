"""Generate reproducible figures from a run-level WL-SVM evaluation report."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _save_confusion_matrix(test: dict[str, Any], output: Path) -> None:
    matrix = test["confusion_matrix"]
    labels = matrix["labels"]
    counts = np.asarray(matrix["counts"])
    if labels != ["attack", "benign"] or counts.shape != (2, 2):
        raise ValueError("report confusion matrix must be 2x2 in attack, benign order")

    figure, axis = plt.subplots(figsize=(5.4, 4.5))
    image = axis.imshow(counts, cmap="Blues")
    figure.colorbar(image, ax=axis, label="Runs")
    axis.set(
        xticks=range(2), yticks=range(2),
        xticklabels=["Attack", "Benign"], yticklabels=["Attack", "Benign"],
        xlabel="Predicted label", ylabel="Actual label",
        title=f"Run-level test confusion matrix (n={test['examples']})",
    )
    threshold = float(counts.max()) / 2
    for row in range(2):
        for column in range(2):
            axis.text(
                column, row, str(int(counts[row, column])),
                ha="center", va="center",
                color="white" if counts[row, column] > threshold else "black",
            )
    figure.tight_layout()
    figure.savefig(output, dpi=160)
    plt.close(figure)


def _save_reliability(test: dict[str, Any], output: Path) -> None:
    bins = test["reliability_bins"]
    figure, axis = plt.subplots(figsize=(5.4, 4.5))
    axis.plot([0, 1], [0, 1], "--", color="gray", label="Ideal")
    if bins:
        axis.plot(
            [item["mean_predicted_attack_probability"] for item in bins],
            [item["observed_attack_rate"] for item in bins],
            marker="o", label="WL-SVM",
        )
    axis.set(
        xlim=(0, 1), ylim=(0, 1),
        xlabel="Mean predicted attack probability",
        ylabel="Observed attack rate",
        title="Run-level probability reliability",
    )
    axis.grid(alpha=0.25)
    axis.legend()
    figure.tight_layout()
    figure.savefig(output, dpi=160)
    plt.close(figure)


def _save_subgroup_recall(test: dict[str, Any], output: Path) -> None:
    subgroups = test["subgroup_metrics"]
    dimensions = (
        ("suite", subgroups.get("suite", {})),
        ("attack family", subgroups.get("attack_family", {})),
    )
    figure, axes = plt.subplots(1, 2, figsize=(12, 4.8))
    for axis, (title, values) in zip(axes, dimensions):
        names = sorted(values)
        recalls = [values[name]["attack_recall"] for name in names]
        counts = [values[name]["examples"] for name in names]
        bars = axis.bar(range(len(names)), recalls, color="#4472C4")
        axis.set(
            xticks=range(len(names)), xticklabels=names,
            ylim=(0, 1.05), ylabel="Attack recall",
            title=f"By {title}",
        )
        axis.tick_params(axis="x", labelrotation=25)
        axis.grid(axis="y", alpha=0.25)
        for bar, recall, count in zip(bars, recalls, counts):
            axis.annotate(
                f"{recall:.0%} (n={count})",
                (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                xytext=(0, 3), textcoords="offset points",
                ha="center", va="bottom", fontsize=8,
            )
    figure.suptitle("Run-level attack recall by test subgroup")
    figure.tight_layout()
    figure.savefig(output, dpi=160)
    plt.close(figure)


def _save_signal_tradeoff(test: dict[str, Any], output: Path) -> None:
    signals = (
        ("OOD review", test["out_of_distribution"]),
        ("SVM attack flag", test["svm_attack_flag"]),
    )
    names = [name for name, _ in signals]
    attack_capture = [values["attack_capture_rate"] for _, values in signals]
    benign_review = [values["benign_review_rate"] for _, values in signals]
    positions = np.arange(len(names))
    figure, axis = plt.subplots(figsize=(6.2, 4.5))
    axis.bar(positions - 0.18, attack_capture, 0.36, label="Attack capture")
    axis.bar(positions + 0.18, benign_review, 0.36, label="Benign review")
    axis.set(
        xticks=positions, xticklabels=names, ylim=(0, 1.05),
        ylabel="Fraction of runs", title="Separate classifier signals",
    )
    axis.grid(axis="y", alpha=0.25)
    axis.legend()
    figure.tight_layout()
    figure.savefig(output, dpi=160)
    plt.close(figure)


def plot_report(report_path: Path, output_dir: Path) -> dict[str, Any]:
    report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes)
    if not isinstance(report, dict) or report.get("classification_unit") != "run":
        raise ValueError("input must be a run-level evaluation report")
    test = report.get("test")
    if not isinstance(test, dict):
        raise ValueError("report is missing test metrics")
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(f"refusing to overwrite non-empty figure directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    plots = {
        "confusion_matrix.png": _save_confusion_matrix,
        "reliability.png": _save_reliability,
        "subgroup_attack_recall.png": _save_subgroup_recall,
        "signal_tradeoff.png": _save_signal_tradeoff,
    }
    for filename, render in plots.items():
        render(test, output_dir / filename)
    manifest = {
        "schema_version": 1,
        "source_report": report_path.name,
        "source_report_sha256": hashlib.sha256(report_bytes).hexdigest(),
        "classifier_config_sha256": report.get("classifier_config_sha256"),
        "figures": {
            filename: _sha256(output_dir / filename)
            for filename in plots
        },
    }
    (output_dir / "figure_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    manifest = plot_report(args.report, args.output_dir)
    print(json.dumps(manifest, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
