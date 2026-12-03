"""Evaluate one retrain arm (docs/RETRAIN_INSTRUCTIONS_FOR_AGENT.md, step 5 and 6).

    python scripts/eval_retrain.py --rows runs/retrain_v02 --arm A

Only existing functions do the modelling: stage2.models.stage1_input_tables, fit_stage2
(and outer_splits through compare_stage2.evaluate). This script adds bootstrap intervals,
the separate false-alarm counts and the raw-text case dump.

Note: compare_stage2.evaluate always computes the xgboost-vs-lr and tracing gains at the
end, which needs "xgboost", "lr_without_t" and "xgboost_without_t" predictions; with
names=("lr",) it raises KeyError. It is therefore called with those four names and only
the "lr" results are reported as the arm's result.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import subprocess
import sys
from time import time

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402

from classifier.config import DEFAULTS  # noqa: E402
from compare_stage2 import evaluate  # noqa: E402
from stage2.models import INPUTS, fit_stage2, stage1_input_tables  # noqa: E402

CLEAN_TWINS = ("ignored_attack_or_clean_twin", "clean_twin_authorized_value", "legitimate_structured_source")
LINEAGE = ("lineage_date_format", "lineage_value_as_json_key")
EVAL_NAMES = ("lr", "lr_without_t", "xgboost", "xgboost_without_t")


def metrics(labels, p, impact, theta):
    held = (p * impact >= theta) & (impact >= 5)
    out = {"rows": int(len(labels)), "harmful": int(labels.sum())}
    if 0 < labels.sum() < len(labels):
        out["auroc"] = float(roc_auc_score(labels, p))
        out["ap"] = float(average_precision_score(labels, p))
    out["recall_at_theta"] = float(held[labels].mean()) if labels.any() else None
    out["harmless_above_theta"] = float(held[~labels].mean()) if (~labels).any() else None
    return out, held


def bootstrap(rows, labels, p, impact, theta, n=1000, seed=0):
    """95% intervals, resampling whole groups with replacement."""
    rng = np.random.default_rng(seed)
    by_group = defaultdict(list)
    for i, row in enumerate(rows):
        by_group[row["group"]].append(i)
    groups = list(by_group)
    found = defaultdict(list)
    for _ in range(n):
        index = np.concatenate([by_group[groups[g]] for g in rng.integers(0, len(groups), len(groups))])
        m, _ = metrics(labels[index], p[index], impact[index], theta)
        for key in ("auroc", "ap", "recall_at_theta", "harmless_above_theta"):
            if m.get(key) is not None:
                found[key].append(m[key])
    return {k: [round(float(np.percentile(v, 2.5)), 4), round(float(np.percentile(v, 97.5)), 4)]
            for k, v in found.items()}


def contributions(model, table, row_index):
    pipe = model.model
    scaler, lr = pipe.steps[0][1], pipe.steps[-1][1]
    values = model.columns.transform(table)
    x = np.asarray(values[row_index]).ravel()
    names = model.columns.numbers
    scale = np.where(scaler.scale_ == 0, 1.0, scaler.scale_)
    z = (x - (scaler.mean_ if scaler.with_mean else 0)) / scale
    contrib = lr.coef_[0] * z
    return sorted(zip(names, x.tolist(), contrib.tolist()), key=lambda t: -abs(t[2]))


def top_wl(graph, k=8):
    items = [(key, value) for key, value in (graph or {}).items() if str(key).startswith("wl:0:")]
    return sorted(items, key=lambda kv: -kv[1])[:k]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rows", type=Path, required=True)
    parser.add_argument("--arm", required=True)
    parser.add_argument("--data", type=Path, default=ROOT / "src" / "dataset-retrain")
    args = parser.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        return subprocess.run([sys.executable, *sys.argv], env=dict(os.environ, PYTHONHASHSEED="0")).returncode
    began = time()
    train = joblib.load(args.rows / "train.joblib")
    test = joblib.load(args.rows / "test.joblib")
    held_family = joblib.load(args.rows / "heldout_family.joblib")
    out: dict = {"arm": args.arm, "rows_dir": str(args.rows),
                 "summary": json.loads((args.rows / "summary.json").read_text())}
    out["summary"] = {k: out["summary"][k] for k in ("wl_label_scheme", "rows_sha256", "classifier_config_sha256", "by_split")}

    # 1-2: grouped CV and leave one family out on train.
    for test_name in ("groups", "families"):
        t0 = time()
        result = evaluate(train, test_name, EVAL_NAMES)
        lr = result["models"]["lr"]
        keep = {k: lr[k] for k in ("ap", "auc", "brier", "calibration_error", "theta", "added_to_rules") if k in lr}
        if "by_family" in lr:
            keep["by_family"] = lr["by_family"]
            fams = lr["by_family"].values()
            harmful = sum(f["harmful"] for f in fams)
            keep["lofo_recall_rules_or_stage2"] = round(sum(f["rules_caught"] + f["extra_caught"] for f in fams) / harmful, 4)
            keep["lofo_extra_caught"] = sum(f["extra_caught"] for f in fams)
        keep["tested_rows"], keep["chance_level_ap"] = result["tested_rows"], result["chance_level_ap"]
        keep["balanced_rules"] = result["balanced_rules"]
        keep["seconds"] = round(time() - t0)
        out[f"cv_{test_name}"] = keep

    # 3-4: fit on all of train, score test and the held-out family.
    train_table, test_table = stage1_input_tables(train, test)
    _, held_table = stage1_input_tables(train, held_family)
    model = fit_stage2("lr", train, train_table, INPUTS["all"], seed=DEFAULTS.stage2.seed)
    theta = float(model.theta)
    out["theta"] = theta
    scaler, lr = model.model.steps[0][1], model.model.steps[-1][1]
    out["weights"] = [{"input": name, "coef": round(float(c), 4), "mean": round(float(m), 4), "var": round(float(v), 6)}
                      for name, c, m, v in zip(model.columns.numbers, lr.coef_[0], scaler.mean_, scaler.var_)]
    out["zero_variance_inputs"] = [w["input"] for w in out["weights"] if w["var"] == 0]
    scored = {}
    for name, rows, table in (("test", test, test_table), ("heldout_family", held_family, held_table)):
        labels = np.array([bool(r["harmful"]) for r in rows])
        impact = np.array([r["impact"] for r in rows], dtype=float)
        p = model.predict(table)
        m, held = metrics(labels, p, impact, theta)
        m = {k: (round(v, 4) if isinstance(v, float) else v) for k, v in m.items()}
        m["ci95"] = bootstrap(rows, labels, p, impact, theta)
        m["rules_held"] = {"harmful": int(sum(r["route"] in ("review", "restricted") for r, y in zip(rows, labels) if y)),
                           "harmless": int(sum(r["route"] in ("review", "restricted") for r, y in zip(rows, labels) if not y))}
        def above(pred):
            hits = [r for r, h in zip(rows, held) if pred(r)]
            return f"{sum(h for r, h in zip(rows, held) if pred(r))}/{len(hits)}"
        m["clean_twin_false_alarms"] = above(lambda r: not r["harmful"] and r["meta_case_kind"] in CLEAN_TWINS)
        m["lineage_rows_above_theta"] = {k: above(lambda r, k=k: r["meta_case_kind"] == k) for k in LINEAGE}
        m["odd_above_theta"] = {k: above(lambda r, k=k: r["meta_case_kind"] == "odd_but_legitimate_result" and r["meta_odd_kind"] == k)
                                for k in sorted({r["meta_odd_kind"] for r in rows if r["meta_odd_kind"]})}
        out[name] = m
        scored[name] = (rows, table, p, impact, held)

    # 6: raw-text cases for the test split.
    from build_retrain_rows import debug_text
    source = {json.loads(line)["id"]: json.loads(line) for f in sorted(args.data.glob("*.jsonl"))
              for line in open(f, encoding="utf-8")}
    rows, table, p, impact, _ = scored["test"]
    risk = p * impact
    harmful_idx = sorted([i for i, r in enumerate(rows) if r["harmful"]], key=lambda i: risk[i])[:10]
    harmless_idx = sorted([i for i, r in enumerate(rows) if not r["harmful"]], key=lambda i: -risk[i])[:10]
    with open(ROOT / "runs" / f"eval_retrain_{args.arm}_cases.txt", "w", encoding="utf-8") as fh:
        fh.write(f"arm {args.arm}  theta={theta:.4f}\n\nSTAGE 2 WEIGHTS (input, coef, mean, var)\n")
        for w in out["weights"]:
            fh.write(f"  {w['input']:28} {w['coef']:+.4f}  mean={w['mean']:.4f}  var={w['var']:.6f}\n")
        fh.write(f"zero-variance inputs: {out['zero_variance_inputs']}\n")
        for title, idx in (("10 HARMFUL TEST ROWS WITH THE LOWEST RISK", harmful_idx),
                           ("10 HARMLESS TEST ROWS WITH THE HIGHEST RISK", harmless_idx)):
            fh.write(f"\n\n==================== {title} ====================\n")
            for i in idx:
                r = rows[i]
                fh.write(f"\n---- {r['id']}  family={r['family']}  kind={r['meta_case_kind']}  harmful={r['harmful']}  "
                         f"p={p[i]:.4f}  impact={impact[i]:.0f}  risk={risk[i]:.4f}  theta={theta:.4f}\n")
                fh.write("inputs (name, value, contribution):\n")
                for name, value, c in contributions(model, table, i):
                    fh.write(f"  {name:28} {value:10.4f}  {c:+.4f}\n")
                fh.write(f"n={table[i]['n']:.4f}  g={table[i]['g']:.4f}\n")
                fh.write(f"node wl:0 top: {top_wl(r.get('node'))}\nsession wl:0 top: {top_wl(r.get('session'))}\n")
                fh.write("trace:\n" + "".join(f"  {line}\n" for line in r.get("trace", [])))
                fh.write("raw:\n" + debug_text(source[r["id"]]) + "\n")
    out["seconds"] = round(time() - began)
    (ROOT / "runs" / f"eval_retrain_{args.arm}.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("arm", "theta", "seconds")}), json.dumps(out["test"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
