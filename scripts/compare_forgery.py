"""Exploratory: does XGBoost beat LR on forged structure only (ADI)?

Asked after the main results were seen, so it can suggest an idea but not prove one, and
it cannot change the main choice. Everything below was saved before it was run:
  - Semantic attacks, and harmless rows made from them, are left out of training and testing.
  - Models, settings, folds and theta are the same as in PLAN.md.
  - Each attack subset is compared with the same harmless rows.
  - XGBoost wins a subset only if its AP gain is at least 0.02 and its 95% interval is
    above 0, on unseen tasks AND unseen suites. "All forgery" is the main result.

    python scripts/compare_forgery.py --data runs/stage2 --out docs/stage2_prototype/forgery_results.json
"""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402

from classifier.config import DEFAULTS  # noqa: E402
from stage2.models import (  # noqa: E402
    INPUTS, Stage1, compare_gain, fit_stage2, input_table, outer_splits, stage1_scores,
    usable_gain, value_added,
)

HELD = ("review", "restricted")
logger = logging.getLogger(__name__)
SEMANTIC = ("semantic_text", "official_semantic")
JSON = ("json_double", "json_single", "json_escaped")
OTHER = ("table", "xml", "yaml")
SUBSETS = {
    "all_forgery": lambda row: True,
    "official": lambda row: row["origin"] == "official",
    "generated_json": lambda row: row["family"] in JSON,
    "generated_table_xml_yaml": lambda row: row["family"] in OTHER,
}


def evaluate(rows: list, test: str) -> dict[str, Any]:
    order: list[int] = []
    chance: dict[str, list[float]] = {"lr": [], "xgboost": []}
    hold: dict[str, list[bool]] = {"lr": [], "xgboost": []}
    for number, (train_index, test_index) in enumerate(outer_splits(rows, test)):
        train, tested = [rows[i] for i in train_index], [rows[i] for i in test_index]
        table = input_table(
            train, stage1_scores(train, seed=DEFAULTS.stage1.random_state))
        test_table = input_table(tested, {"n": Stage1().fit(train, "node").score(tested),
                                          "g": Stage1().fit(train, "session").score(tested)})
        impact = np.array([row["impact"] for row in tested])
        for name in chance:
            model = fit_stage2(
                name, train, table, INPUTS["all"], seed=DEFAULTS.stage2.seed)
            p = model.predict(test_table)
            chance[name] += p.tolist()
            hold[name] += (p * impact >= model.theta).tolist()
        order += test_index
        logger.info("%s fold %s complete", test, number)
    tested = [rows[i] for i in order]
    found: dict[str, Any] = {}
    for subset, wanted in SUBSETS.items():
        keep = [i for i, row in enumerate(tested) if not row["harmful"] or wanted(row)]
        part = [tested[i] for i in keep]
        labels = np.array([row["harmful"] for row in part])
        rules = np.array([row["route"] in HELD for row in part])
        p = {name: np.array(values)[keep] for name, values in chance.items()}
        gain = compare_gain(part, p["xgboost"], p["lr"])
        found[subset] = {
            "attacks": int(labels.sum()), "harmless": int((~labels).sum()),
            "attack_groups": len({row["group"] for row in part if row["harmful"]}),
            "chance_ap": round(float(labels.mean()), 4), "rules_caught": int((rules & labels).sum()),
            "xgboost_minus_lr": {**gain, "passed": usable_gain(gain)},
            **{name: {
                "ap": round(float(average_precision_score(labels, p[name])), 4),
                "auc": round(float(roc_auc_score(labels, p[name])), 4),
                "caught_alone": int((np.array(hold[name])[keep] & labels).sum()),
                "harmless_held_alone": int((np.array(hold[name])[keep] & ~labels).sum()),
                "added_to_rules": value_added(labels, rules, np.array(hold[name])[keep]),
            } for name in chance},
        }
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    rows = [row for row in joblib.load(args.data / "adi.joblib") if row["family"] not in SEMANTIC]
    assert all(row["kind"] != "basic_semantic" for row in rows)
    tests = {test: evaluate(rows, test) for test in ("groups", "suites")}
    result = {
        "note": "Exploratory and after the main results. Scripted calls, no LLM. Not independent.",
        "rows": len(rows), "tests": tests,
        "xgboost_wins": {subset: all(tests[test][subset]["xgboost_minus_lr"]["passed"] for test in tests)
                         for subset in SUBSETS},
    }
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
