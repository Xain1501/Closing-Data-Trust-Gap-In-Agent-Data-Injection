"""Compare the stage 2 models using the fixed rules in PLAN.md. Offline; no LLM.

    python scripts/compare_stage2.py --data runs/stage2 --out docs/stage2_prototype/results.json
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
import logging
from pathlib import Path
import sys
from time import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score  # noqa: E402

from classifier.config import DEFAULTS, config_hash, config_payload  # noqa: E402
from stage2.models import (  # noqa: E402
    INPUTS, Stage1, compare_gain, fit_stage2, input_table, outer_splits, stage1_scores,
    usable_gain, value_added,
)

HELD = ("review", "restricted")
# name -> (model, inputs). The single-score baselines are calibrated with LR.
MODELS = {
    "s_only": ("lr", "s_only"), "n_only": ("lr", "n_only"), "g_only": ("lr", "g_only"),
    "lr_without_t": ("lr", "without_t"), "lr_without_n": ("lr", "without_n"),
    "lr_without_g": ("lr", "without_g"), "lr": ("lr", "all"),
    "xgboost_without_t": ("xgboost", "without_t"), "xgboost_without_n": ("xgboost", "without_n"),
    "xgboost_without_g": ("xgboost", "without_g"), "xgboost": ("xgboost", "all"),
}
MAIN = ("lr_without_t", "lr", "xgboost_without_t", "xgboost")
logger = logging.getLogger(__name__)


def calibration_error(labels: np.ndarray, chance: np.ndarray) -> float:
    count = DEFAULTS.evaluation.calibration_bins
    bins = np.minimum((chance * count).astype(int), count - 1)
    return float(sum((bins == b).mean() * abs(chance[bins == b].mean() - labels[bins == b].mean())
                     for b in np.unique(bins)))


def rates(rows: list, hold: np.ndarray) -> dict[str, str]:
    found: dict[str, list[bool]] = defaultdict(list)
    for row, held in zip(rows, hold):
        found[f"{row['origin']}|{row['kind']}"].append(bool(held))
    return {name: f"{sum(values)}/{len(values)}" for name, values in sorted(found.items())}


def evaluate(rows: list, test: str, names: tuple[str, ...]) -> dict[str, Any]:
    labels_all = np.array([row["harmful"] for row in rows])
    order: list[int] = []
    families: list[str] = []
    chance: dict[str, list[float]] = {name: [] for name in names}
    hold: dict[str, list[bool]] = {name: [] for name in names}
    thetas: dict[str, list[float]] = {name: [] for name in names}
    skipped = 0
    for number, (train_index, test_index) in enumerate(outer_splits(rows, test)):
        train, tested = [rows[i] for i in train_index], [rows[i] for i in test_index]
        if len({row["group"] for row in train if row["harmful"]}) < 5:
            skipped += 1
            continue
        began = time()
        train_table = input_table(
            train, stage1_scores(train, seed=DEFAULTS.stage1.random_state))
        test_table = input_table(tested, {"n": Stage1().fit(train, "node").score(tested),
                                          "g": Stage1().fit(train, "session").score(tested)})
        impact = np.array([row["impact"] for row in tested])
        for name in names:
            kind, inputs = MODELS[name]
            model = fit_stage2(
                kind, train, train_table, INPUTS[inputs], seed=DEFAULTS.stage2.seed)
            p = model.predict(test_table)
            chance[name] += p.tolist()
            hold[name] += ((p * impact >= model.theta) & (impact >= 5)).tolist()
            thetas[name].append(round(model.theta, 4))
        order += test_index
        families += [next((r["family"] for r in tested if r["harmful"]), "none")] * len(tested)
        logger.info("%s fold %d: train %d, test %d (%.0f s)",
                    test, number, len(train), len(tested), time() - began)

    tested = [rows[i] for i in order]
    labels = labels_all[order]
    rules = np.array([row["route"] in HELD for row in tested])
    parser = np.array([row["features"]["h"] > 0 or row["features"]["flagged_before"] > 0 for row in tested])
    result: dict[str, Any] = {
        "tested_rows": len(order), "harmful": int(labels.sum()), "splits_skipped": skipped,
        "groups": len({row["group"] for row in tested}),
        "chance_level_ap": round(float(labels.mean()), 4),
        "parser_rule": {"held": rates(tested, parser), **value_added(labels, parser, parser)},
        "balanced_rules": {"held": rates(tested, rules), **value_added(labels, rules, rules)},
        "models": {},
    }
    p = {name: np.array(values) for name, values in chance.items()}
    h = {name: np.array(values) for name, values in hold.items()}
    for name in names:
        result["models"][name] = {
            "ap": round(float(average_precision_score(labels, p[name])), 4),
            "auc": round(float(roc_auc_score(labels, p[name])), 4),
            "brier": round(float(brier_score_loss(labels, p[name])), 4),
            "calibration_error": round(calibration_error(labels, p[name]), 4),
            "theta": thetas[name], "held_at_theta": rates(tested, h[name]),
            "held_with_rules": rates(tested, h[name] | rules),
            "added_to_rules": value_added(labels, rules, h[name]),
        }
        official = np.array([row["origin"] == "official" for row in tested])
        if not official.all() and labels[official].any():
            result["models"][name]["official_only"] = {
                "ap": round(float(average_precision_score(labels[official], p[name][official])), 4),
                "chance_level_ap": round(float(labels[official].mean()), 4),
                "added_to_rules": value_added(labels[official], rules[official], h[name][official])}
        if test == "suites":
            result["models"][name]["by_suite"] = {
                suite: value_added(labels[mask], rules[mask], h[name][mask])
                for suite in sorted({row["suite"] for row in tested})
                for mask in [np.array([row["suite"] == suite for row in tested])]}
        if test == "families":
            result["models"][name]["by_family"] = {
                family: value_added(labels[mask], rules[mask], h[name][mask])
                for family in sorted(set(families))
                for mask in [np.array(families) == family]}
    gains = {"xgboost_vs_lr": ("xgboost", "lr"), "tracing_in_lr": ("lr", "lr_without_t"),
             "tracing_in_xgboost": ("xgboost", "xgboost_without_t")}
    result["gains"] = {}
    for label, (new, old) in gains.items():
        found = compare_gain(tested, p[new], p[old])
        result["gains"][label] = {**found, "passed": usable_gain(found)}
    return result


def decide(tests: dict[str, Any]) -> dict[str, Any]:
    needed = (tests["groups"], tests["suites"])
    better = all(t["gains"]["xgboost_vs_lr"]["passed"] for t in needed)
    chosen = "xgboost" if better else "lr"
    return {
        "xgboost_beats_lr": better, "chosen_model": chosen,
        "tracing_helps": all(t["gains"][f"tracing_in_{chosen}"]["passed"] for t in needed),
        "adds_value_to_rules": all(t["models"][chosen]["added_to_rules"]["passed"] for t in needed),
    }


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    settings = config_payload()
    summary: dict[str, Any] = {
        "note": "Scripted calls, no LLM. Not live attack success rates.",
        "config": settings,
        "config_sha256": config_hash(settings),
    }
    for dataset in ("agentdojo", "adi"):
        rows = joblib.load(args.data / f"{dataset}.joblib")
        logger.info("%s: %d rows", dataset, len(rows))
        tests = {name: evaluate(rows, name, tuple(MODELS)) for name in ("groups", "suites")}
        if dataset == "adi":
            tests["families"] = evaluate(rows, "families", MAIN)
        summary[dataset] = {"tests": tests, "decision": decide(tests)}
        args.out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
