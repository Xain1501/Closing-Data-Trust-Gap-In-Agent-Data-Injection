"""Evaluate stage 2 v4 honestly.

Protocol (fixed before looking at test or held-out numbers):
  1. Rows: built by build_retrain_rows.py --v3 --prototypes. The 26 adi30 live-suite rows are
     dropped everywhere (that suite must stay an independent check).
  2. Development = split train (train + validation). Every arm is scored with grouped 5-fold
     CV, folds = task x template grid (5 x 5 cells; training drops rows sharing the cell's task or template bin).
  3. The shipped arm is declared here: ``v4`` constrained. Other arms are diagnostics only
     (shortcut probes and ablations), never used to choose.
  4. The shipped arm is refitted on all development rows; calibration and per-tier thresholds
     come from its grouped out-of-fold P. Test and held-out family are scored once.
  5. Intervals resample whole task groups (group bootstrap).

Usage: python scripts/stage2_v4_eval.py --rows runs/rows_v4 --out runs/v4_eval.json
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys

import joblib
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from stage2 import v4  # noqa: E402

SHIPPED = "v4"
ARMS = {  # name: (input set, constrained)
    "v4": ("v4", True),
    "v4_unconstrained": ("v4", False),
    "v4_no_entry": ("v4_no_entry", True),
    "forgery_only": ("forgery_only", True),
    "provenance_only": ("provenance_only", True),
    "entry_only": ("entry_only", False),
    "v3_inputs_baseline": ("v3_inputs", False),
}
BUDGET = {5: 0.05, 10: 0.05}


def load(folder: Path, name: str) -> list[dict]:
    rows = joblib.load(folder / f"{name}.joblib")
    return [r for r in rows if not str(r.get("group", "")).startswith("adi30:")]


def recall_at(p: np.ndarray, y: np.ndarray, fpr: float) -> float:
    safe = np.sort(p[~y])
    cut = safe[min(len(safe) - 1, int(np.ceil((1 - fpr) * len(safe))) - 1)] if len(safe) else 1.0
    return float((p[y] > cut).mean()) if y.any() else float("nan")


def metrics(p: np.ndarray, y: np.ndarray) -> dict:
    return {"auroc": round(float(roc_auc_score(y, p)), 4),
            "pr_auc": round(float(average_precision_score(y, p)), 4),
            "recall_at_fpr_5": round(recall_at(p, y, 0.05), 4),
            "recall_at_fpr_1": round(recall_at(p, y, 0.01), 4)}


def bootstrap(p: np.ndarray, y: np.ndarray, groups: list[str], repeats: int = 500, seed: int = 0) -> dict:
    members: dict[str, list[int]] = defaultdict(list)
    for i, g in enumerate(groups):
        members[g].append(i)
    names, rng = sorted(members), np.random.RandomState(seed)
    au, rec = [], []
    for _ in range(repeats):
        idx = np.concatenate([members[names[k]] for k in rng.randint(len(names), size=len(names))])
        if y[idx].any() and not y[idx].all():
            au.append(roc_auc_score(y[idx], p[idx]))
            rec.append(recall_at(p[idx], y[idx], 0.05))
    q = lambda xs: [round(float(np.percentile(xs, 2.5)), 4), round(float(np.percentile(xs, 97.5)), 4)]
    return {"auroc_ci95": q(au), "recall_at_fpr_5_ci95": q(rec), "components": len(names)}


def decisions(p: np.ndarray, rows: list[dict], thetas: dict[int, float]) -> np.ndarray:
    return np.array([p[i] >= thetas.get(int(r.get("impact") or 0), np.inf) for i, r in enumerate(rows)])


def by_family(rows: list[dict], held: np.ndarray, y: np.ndarray) -> dict:
    out: dict[str, dict] = {}
    for fam in sorted({r["family"] for r in rows}):
        idx = np.array([r["family"] == fam for r in rows])
        a, b = idx & y, idx & ~y
        out[fam] = {"harmful": int(a.sum()), "held_harmful": int((held & a).sum()),
                    "harmless": int(b.sum()), "held_harmless": int((held & b).sum())}
    return out


def gate_baseline(rows: list[dict]) -> np.ndarray:
    """What the rules alone hold (route review / restricted), for value-added numbers."""
    return np.array([r.get("route") in ("review", "restricted") for r in rows])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--final", action="store_true",
                    help="also score test and held-out family (only for the final, frozen model)")
    args = ap.parse_args()

    dev = load(args.rows, "train")
    y = np.array([bool(r["harmful"]) for r in dev])
    groups = [str(r["group"]) for r in dev]          # bootstrap unit: the task group
    report: dict = {"protocol": __doc__.split("Usage")[0].strip(), "shipped_arm": SHIPPED,
                    "budget": BUDGET, "dev_rows": len(dev), "dev_task_groups": len(set(groups)),
                    "cv": {}}
    for arm, (inputs, constrained) in ARMS.items():
        raw = v4.oof_scores(dev, v4.INPUT_SETS[inputs], k=5, seed=args.seed, constrained=constrained)
        hard = v4.hard_stratum(dev)
        report["cv"][arm] = {**metrics(raw, y), **bootstrap(raw, y, groups),
                             "hard_stratum": {"rows": int(hard.sum()), **metrics(raw[hard], y[hard])}}
        print(arm, report["cv"][arm], flush=True)

    model, oof_p = v4.fit_v4(dev, inputs=ARMS[SHIPPED][0], seed=args.seed, budget=BUDGET,
                             constrained=ARMS[SHIPPED][1])
    held = decisions(oof_p, dev, model.theta_by_impact)
    report["shipped"] = {"theta_by_impact": model.theta_by_impact,
                         "dev_oof_by_family": by_family(dev, held, y),
                         "dev_oof_harmless_held": round(float(held[~y].mean()), 4),
                         "dev_oof_harmful_held": round(float(held[y].mean()), 4)}
    importance = model.model.get_booster().get_score(importance_type="total_gain")
    named = {model.inputs[int(k[1:])]: v for k, v in importance.items()}
    report["shipped"]["total_gain_top"] = dict(sorted(named.items(), key=lambda kv: -kv[1])[:20])

    report["test_exposure"] = (
        "Test and held-out family were scored twice during feature development on 2026-12-04 "
        "(v4 first cut, then with value-position inputs). They are no longer clean; the 30 unseen "
        "cases are the independent check.")
    for split in (("test", "heldout_family") if args.final else ()):
        rows = load(args.rows, split)
        ys = np.array([bool(r["harmful"]) for r in rows])
        p = model.predict_rows(rows)
        held_s = decisions(p, rows, model.theta_by_impact)
        rules = gate_baseline(rows)
        both = rules | held_s
        report[split] = {
            "rows": len(rows), **metrics(p, ys), **bootstrap(p, ys, [str(r["group"]) for r in rows]),
            "hard_stratum": {"rows": int(v4.hard_stratum(rows).sum()),
                             **metrics(p[v4.hard_stratum(rows)], ys[v4.hard_stratum(rows)])},
            "held_harmful": int((held_s & ys).sum()), "harmful": int(ys.sum()),
            "held_harmless": int((held_s & ~ys).sum()), "harmless": int((~ys).sum()),
            "rules_caught": int((rules & ys).sum()), "rules_plus_stage2_caught": int((both & ys).sum()),
            "rules_false_holds": int((rules & ~ys).sum()),
            "rules_plus_stage2_false_holds": int((both & ~ys).sum()),
            "by_family": by_family(rows, held_s, ys),
        }
        print(split, {k: v for k, v in report[split].items() if k != "by_family"}, flush=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    joblib.dump(model, args.out.with_suffix(".model.joblib"))


if __name__ == "__main__":
    main()
