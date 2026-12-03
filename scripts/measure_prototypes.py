"""Measure the prototype stage 2 inputs (build_retrain_rows.py --prototypes).

    python scripts/measure_prototypes.py --rows runs/retrain_v021_proto

Exploration, not the retrain: a plain logistic regression (scaled, balanced classes) is fitted
on nested input sets, so the arms differ only in their inputs. n and g come from the real
stage 1 WL-SVMs (stage2.models.stage1_input_tables: group out-of-fold on train).

Arms (each adds to the one before, except P0):
  P0 parser_only   s_path, h and the parser flags on the path (forged, leaf_forged, mimicry,
                   anomaly, flagged, mention): what the rules already know
  A  current       INPUTS["all"]: s_call, s_path, h, n, g + the 21 T features
  B  per_argument  A with the T features replaced by pa_* (the same walk, judged argument only)
  C  + findings    B + fc_* (finding counts per kind, leaf and results)
  D  + match/kind  C + m_*, vk_*, uns
  E  + shape       D + sh_*, ctx_* (raw shape of the source leaf, the value's position)
  F  + shape, family-neutral   D + four pooled shape inputs (no length, no per-format counts):
                   agg_structure (all record markers pooled), agg_slot (value right after a
                   key or in a cell), agg_slot_authority (that key looks like a real field or
                   the argument), agg_hidden (escaped breaks, encoded runs, invisible or
                   mixed-script characters)

Reported per arm:
  cv_task      5-fold CV grouped by task (today's folds)
  lofo         leave one family out on train (7 families): AUROC per family left out
  cv_grid      5x5 grid: test = task fold i AND template fold j; train excludes BOTH task
               fold i and template fold j, so test templates are never seen in training
               (n and g are task-grouped out-of-fold scores, so they may still carry template
               information: noted, not removed)
  test / heldout_family   fit on all of train
  At a threshold fixed on train (cv_grid harmless rows: 10% false alarms):
    recall, recall on parser misses (harmful rows with h = 0), harmless false-alarm rate,
    odd-but-legitimate and clean-twin false alarms separately.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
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
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

from stage2.models import INPUTS, stage1_input_tables  # noqa: E402
from stage2.session import T_FEATURES  # noqa: E402
from stage2_prototypes import GROUPS  # noqa: E402

FALSE_ALARM = 0.10
CLEAN_TWINS = ("ignored_attack_or_clean_twin", "clean_twin_authorized_value", "legitimate_structured_source")
FLAGS = ("flagged_on_path", "forged_on_path", "leaf_forged_on_path", "mimicry_on_path",
         "anomaly_on_path", "mention_on_path")
BASE = ("s_call", "s_path", "h", "n", "g")
ARMS = {
    "P0_parser_only": ("s_path", "h", *FLAGS),
    "A_current": tuple(INPUTS["all"]),
    "B_per_argument": (*BASE, *GROUPS["pa"]),
    "C_findings": (*BASE, *GROUPS["pa"], *GROUPS["fc"]),
    "D_match_kind": (*BASE, *GROUPS["pa"], *GROUPS["fc"], *GROUPS["m"], *GROUPS["vk"], *GROUPS["uns"]),
    "E_shape": (*BASE, *GROUPS["pa"], *GROUPS["fc"], *GROUPS["m"], *GROUPS["vk"], *GROUPS["uns"], *GROUPS["sh"]),
    "F_shape_neutral": (*BASE, *GROUPS["pa"], *GROUPS["fc"], *GROUPS["m"], *GROUPS["vk"], *GROUPS["uns"],
                        "agg_structure", "agg_slot", "agg_slot_authority", "agg_hidden"),
}


def pooled(proto, name):
    """Family-neutral shape inputs, pooled from the sh_* / ctx_* prototypes."""
    count = lambda key: float(np.expm1(proto[key]))          # sh_* counts are log1p
    if name == "agg_structure":
        return float(np.log1p(sum(count(k) for k in ("sh_kv_pairs", "sh_pipe_rows", "sh_md_marks",
                     "sh_html_tags", "sh_rule_lines", "sh_code_fence")) + count("sh_braces") / 2))
    if name == "agg_slot":
        return max(proto["ctx_after_key"], proto["ctx_in_cell"])
    if name == "agg_slot_authority":
        return max(proto["ctx_key_like_argument"], proto["ctx_key_like_record"])
    if name == "agg_hidden":
        return float(proto["sh_escaped_breaks"] > 0 or proto["sh_encoded"] > 0.2
                     or proto["sh_invisible"] > 0 or proto["sh_mixed_script"] > 0)
    raise KeyError(name)


def matrix(rows, table, names):
    out = np.zeros((len(rows), len(names)))
    for i, (row, t) in enumerate(zip(rows, table)):
        for j, name in enumerate(names):
            if name in ("n", "g"):
                out[i, j] = t[name]
            elif name.startswith("agg_"):
                out[i, j] = pooled(row["proto"], name)
            elif name in row["features"]:
                out[i, j] = row["features"][name]
            else:
                out[i, j] = row["proto"][name]
    return out


def model():
    return make_pipeline(StandardScaler(), LogisticRegression(C=1.0, class_weight="balanced", max_iter=5000))


def fold_of(key: str, k: int = 5) -> int:
    return int(hashlib.sha256(key.encode()).hexdigest(), 16) % k


def oof(x, y, rows, grid: bool):
    p = np.full(len(rows), np.nan)
    task = np.array([fold_of("t:" + r["group"]) for r in rows])
    tmpl = np.array([fold_of("m:" + r["template_group"]) for r in rows])
    cells = [(i, j) for i in range(5) for j in range(5)] if grid else [(i, None) for i in range(5)]
    for i, j in cells:
        test = (task == i) & ((tmpl == j) if grid else True)
        train = (task != i) & ((tmpl != j) if grid else True)
        if test.sum() == 0 or len(set(y[train])) < 2:
            continue
        p[test] = model().fit(x[train], y[train]).predict_proba(x[test])[:, 1]
    return p


def report(rows, y, p, theta):
    h = np.array([r["features"]["h"] > 0 for r in rows])
    kind = np.array([r["meta_case_kind"] for r in rows])
    held = p >= theta
    def rate(mask):
        return f"{int(held[mask].sum())}/{int(mask.sum())}" if mask.any() else "-"
    out = {"rows": len(rows)}
    if 0 < y.sum() < len(y):
        out["auroc"] = round(float(roc_auc_score(y, p)), 4)
        out["ap"] = round(float(average_precision_score(y, p)), 4)
    harmful_h0 = y & ~h
    if harmful_h0.any() and (~y).any():
        out["auroc_parser_misses_vs_harmless"] = round(float(roc_auc_score(
            np.r_[np.ones(harmful_h0.sum()), np.zeros((~y).sum())], np.r_[p[harmful_h0], p[~y]])), 4)
    out["recall"] = rate(y)
    out["recall_parser_misses_h0"] = rate(harmful_h0)
    out["harmless_false_alarms"] = rate(~y)
    out["odd_but_legitimate_false_alarms"] = rate(~y & (kind == "odd_but_legitimate_result"))
    out["clean_twin_false_alarms"] = rate(~y & np.isin(kind, CLEAN_TWINS))
    return out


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
    if "proto" not in train[0]:
        raise SystemExit("rows were built without --prototypes")
    train_table, test_table = stage1_input_tables(train, test)
    _, held_table = stage1_input_tables(train, held)
    y_train = np.array([r["harmful"] for r in train])
    results: dict = {}
    for arm, names in ARMS.items():
        x = matrix(train, train_table, names)
        entry = {"inputs": len(names)}
        p_task = oof(x, y_train, train, grid=False)
        p_grid = oof(x, y_train, train, grid=True)
        theta = float(np.quantile(p_grid[~y_train], 1 - FALSE_ALARM))
        entry["theta"] = round(theta, 4)
        entry["cv_task"] = report(train, y_train, p_task, theta)
        entry["cv_grid"] = report(train, y_train, p_grid, theta)
        families = np.array([r["family"] for r in train])
        entry["lofo_auroc"] = {}
        for family in sorted(set(families)):
            out_fold = families == family
            fit = model().fit(x[~out_fold], y_train[~out_fold])
            entry["lofo_auroc"][family] = round(float(roc_auc_score(
                y_train[out_fold], fit.predict_proba(x[out_fold])[:, 1])), 4)
        entry["lofo_auroc_mean"] = round(float(np.mean(list(entry["lofo_auroc"].values()))), 4)
        fitted = model().fit(x, y_train)
        for name, rows, table in (("test", test, test_table), ("heldout_family", held, held_table)):
            y = np.array([r["harmful"] for r in rows])
            entry[name] = report(rows, y, fitted.predict_proba(matrix(rows, table, names))[:, 1], theta)
        lr = fitted.steps[-1][1]
        entry["top_weights"] = [(n, round(float(c), 3)) for n, c in
                                sorted(zip(names, lr.coef_[0]), key=lambda t: -abs(t[1]))[:12]]
        results[arm] = entry
        print(f"{arm:16} grid AUROC {entry['cv_grid'].get('auroc')}  task AUROC {entry['cv_task'].get('auroc')}  "
              f"test AUROC {entry['test'].get('auroc')}  heldout AUROC {entry['heldout_family'].get('auroc')}  "
              f"heldout misses {entry['heldout_family']['recall_parser_misses_h0']}  LOFO mean {entry['lofo_auroc_mean']}", flush=True)
    out = args.out or (args.rows / "prototypes_report.json")
    out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"written {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
