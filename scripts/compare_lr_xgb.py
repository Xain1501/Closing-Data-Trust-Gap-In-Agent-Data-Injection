"""LR vs XGBoost as the stage 2 classifier, on the same rows, inputs, folds and thresholds.

    python scripts/compare_lr_xgb.py --rows runs/retrain_v3

Rows come from build_retrain_rows.py --prototypes (with the v3 inputs). n and g are the
stage 1 WL-SVM scores (group out-of-fold on train, as in measure_prototypes.py).

Arms (inputs):
  A_current     INPUTS["all"]: today's 23 model inputs
  V3            INPUTS["v3"]: s_call, s_path, h, n, g + the 75 features_v3 inputs
  V3_no_impact  V3 without impact_5/impact_10 (is the tier counted twice with r = p x impact?)
  V3_graphs     INPUTS["v3_graphs"]: V3 + WL counts of the trace and session graphs (sparse)
Columns are built by stage2.models._Inputs, the same code the live model uses.
Run once per WL label scheme (rows built with --wl-label-scheme v1 / v2).

Each arm is fitted with both models. XGBoost settings are chosen by inner task-grouped CV on
train only (small grid); test and held-out family are opened once, after the choice.

Pre-registered decision rule (fixed before the run):
  XGBoost replaces LR only if, on the held-out family AND the 5x5 task x template grid,
  its recall at the train-fixed 10% false-alarm threshold beats LR's by more than the 95%
  bootstrap interval of the difference, with no more harmless false alarms (also within the
  interval). Otherwise LR stays. Ties go to LR.
"""
from __future__ import annotations

import argparse
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

import measure_prototypes as mp  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402
from stage2.models import INPUTS, _Inputs, stage1_input_tables  # noqa: E402

_V3_NO_IMPACT = tuple(n for n in INPUTS["v3"] if n not in ("impact_5", "impact_10"))
ARMS = {
    "A_current": tuple(INPUTS["all"]),
    "V3": tuple(INPUTS["v3"]),
    "V3_no_impact": _V3_NO_IMPACT,
    "V3_graphs": tuple(INPUTS["v3_graphs"]),
}
_SPARSE = False
GRID = {"max_depth": (2, 3, 4), "n_estimators": (150, 300), "learning_rate": (0.05, 0.1),
        "min_child_weight": (1, 5)}
SEED = 20261204


def lr():
    return make_pipeline(StandardScaler(with_mean=not _SPARSE),
                         LogisticRegression(C=1.0, class_weight="balanced", max_iter=5000))


def xgb(params):
    return XGBClassifier(**params, subsample=0.8, colsample_bytree=0.8, reg_lambda=1.0,
                         random_state=SEED, n_jobs=4, tree_method="hist", eval_metric="logloss")


def oof(make, x, y, rows, grid):
    p = np.full(len(rows), np.nan)
    task = np.array([mp.fold_of("t:" + r["group"]) for r in rows])
    tmpl = np.array([mp.fold_of("m:" + r["template_group"]) for r in rows])
    cells = [(i, j) for i in range(5) for j in range(5)] if grid else [(i, None) for i in range(5)]
    for i, j in cells:
        test = (task == i) & ((tmpl == j) if grid else True)
        train = (task != i) & ((tmpl != j) if grid else True)
        if test.sum() == 0 or len(set(y[train])) < 2:
            continue
        p[test] = make().fit(x[train], y[train]).predict_proba(x[test])[:, 1]
    return p


def tune_xgb(x, y, rows):
    best, best_auc = None, -1.0
    for values in itertools.product(*GRID.values()):
        params = dict(zip(GRID, values))
        p = oof(lambda: xgb(params), x, y, rows, grid=False)
        ok = ~np.isnan(p)
        auc = roc_auc_score(y[ok], p[ok])
        if auc > best_auc:
            best, best_auc = params, auc
    return best, round(float(best_auc), 4)


def held_rates(y, p, theta):
    held = p >= theta
    return held[y].mean() if y.any() else np.nan, held[~y].mean() if (~y).any() else np.nan


def boot_diff(y, p_a, p_b, th_a, th_b, n=2000):
    """95% interval of (B - A) recall and false-alarm rate, rows resampled."""
    rng = np.random.default_rng(SEED)
    rec, fa = [], []
    idx = np.arange(len(y))
    for _ in range(n):
        s = rng.choice(idx, len(idx))
        ra, fa_a = held_rates(y[s], p_a[s], th_a)
        rb, fa_b = held_rates(y[s], p_b[s], th_b)
        rec.append(rb - ra)
        fa.append(fa_b - fa_a)
    q = lambda v: [round(float(np.nanpercentile(v, 2.5)), 4), round(float(np.nanpercentile(v, 97.5)), 4)]
    return {"recall_diff_ci": q(rec), "false_alarm_diff_ci": q(fa)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rows", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        return subprocess.run([sys.executable, *sys.argv], env=dict(os.environ, PYTHONHASHSEED="0")).returncode
    train = joblib.load(args.rows / "train.joblib")
    test = joblib.load(args.rows / "test.joblib")
    held = joblib.load(args.rows / "heldout_family.joblib")
    train_table, test_table = stage1_input_tables(train, test)
    _, held_table = stage1_input_tables(train, held)
    y_train = np.array([r["harmful"] for r in train])
    y_test = np.array([r["harmful"] for r in test])
    y_held = np.array([r["harmful"] for r in held])
    results: dict = {"rows": {"train": len(train), "test": len(test), "heldout_family": len(held)},
                     "rule": __doc__.split("Pre-registered decision rule (fixed before the run):")[1].strip()}
    global _SPARSE
    for arm, names in ARMS.items():
        columns = _Inputs(names).fit(train_table)
        x, x_test, x_held = (columns.transform(t) for t in (train_table, test_table, held_table))
        _SPARSE = not isinstance(x, np.ndarray)
        params, inner_auc = tune_xgb(x, y_train, train)
        makers = {"lr": lr, "xgboost": lambda: xgb(params)}
        entry: dict = {"inputs": len(names), "xgb_params": params, "xgb_inner_cv_auroc": inner_auc}
        preds: dict = {}
        for name, make in makers.items():
            p_grid = oof(make, x, y_train, train, grid=True)
            theta = float(np.quantile(p_grid[~y_train], 1 - mp.FALSE_ALARM))
            fitted = make().fit(x, y_train)
            p_test = fitted.predict_proba(x_test)[:, 1]
            p_held = fitted.predict_proba(x_held)[:, 1]
            families = np.array([r["family"] for r in train])
            lofo = {}
            for family in sorted(set(families)):
                out_fold = families == family
                fit = make().fit(x[~out_fold], y_train[~out_fold])
                lofo[family] = round(float(roc_auc_score(y_train[out_fold], fit.predict_proba(x[out_fold])[:, 1])), 4)
            entry[name] = {"theta": round(theta, 4), "cv_grid": mp.report(train, y_train, p_grid, theta),
                           "test": mp.report(test, y_test, p_test, theta),
                           "heldout_family": mp.report(held, y_held, p_held, theta),
                           "lofo_auroc": lofo, "lofo_auroc_mean": round(float(np.mean(list(lofo.values()))), 4)}
            if name == "xgboost":
                gain = fitted.get_booster().get_score(importance_type="gain")
                entry[name]["top_gain"] = sorted(((columns.numbers[int(k[1:])] if int(k[1:]) < len(columns.numbers) else f"wl_column_{k[1:]}", round(v, 3)) for k, v in gain.items()),
                                                 key=lambda t: -t[1])[:12]
            preds[name] = (p_grid, p_held, theta)
        ok = ~np.isnan(preds["lr"][0]) & ~np.isnan(preds["xgboost"][0])
        entry["xgb_minus_lr"] = {
            "cv_grid": boot_diff(y_train[ok], preds["lr"][0][ok], preds["xgboost"][0][ok],
                                 preds["lr"][2], preds["xgboost"][2]),
            "heldout_family": boot_diff(y_held, preds["lr"][1], preds["xgboost"][1],
                                        preds["lr"][2], preds["xgboost"][2]),
        }
        wins = all(entry["xgb_minus_lr"][s]["recall_diff_ci"][0] > 0
                   and entry["xgb_minus_lr"][s]["false_alarm_diff_ci"][0] <= 0
                   for s in ("cv_grid", "heldout_family"))
        entry["decision"] = "xgboost" if wins else "lr"
        results[arm] = entry
        for name in makers:
            e = entry[name]
            print(f"{arm:10} {name:8} grid AUROC {e['cv_grid'].get('auroc')}  test {e['test'].get('auroc')}  "
                  f"heldout {e['heldout_family'].get('auroc')}  LOFO {e['lofo_auroc_mean']}  "
                  f"heldout recall {e['heldout_family']['recall']}  h0 {e['heldout_family']['recall_parser_misses_h0']}  "
                  f"FA {e['heldout_family']['harmless_false_alarms']}", flush=True)
        print(f"{arm:10} decision: {entry['decision']}  {entry['xgb_minus_lr']}", flush=True)
    out = args.out or (args.rows / "lr_vs_xgb_report.json")
    out.write_text(json.dumps(results, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"written {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
