"""Train the WL-SVM stage on calls and responses (development rows only; held-out stays closed).

    python scripts/wl_stage/train.py rows.jsonl --responses response_rows.jsonl --name wl-svm
    python scripts/wl_stage/register.py wl-svm

``rows.jsonl`` are Stage 2's argument rows (each holds its graph); ``--responses`` the rows of
``build_response_rows.py``. One model scores both: a response graph starts at the response
field, a call graph at the argument. The report gives the out-of-fold AUROC for each kind.
A Stage 2 model pins the WL model it was trained with, so retraining WL means retraining Stage 2.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from wl_stage import artifact  # noqa: E402
from wl_stage.scorer import WLConfig, WLPathScorer, out_of_fold_wl  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rows", type=Path)
    parser.add_argument("--responses", type=Path, help="response rows (build_response_rows.py)")
    parser.add_argument("--name", default="wl-svm")
    parser.add_argument("--root", type=Path, default=artifact.DEFAULT_ROOT)
    parser.add_argument("--folds", type=int, default=5, help="grouped folds for the dev AUROC")
    args = parser.parse_args(argv)

    from XGBoostStage2.dataset.rows import read_rows
    from XGBoostStage2.model import auroc
    rowset = read_rows(args.rows)
    calls = rowset.select(split="dev", role="train")
    graphs = [r.graph for r in calls]
    labels = [r.label for r in calls]
    groups = [r.scenario_id for r in calls]
    kinds = ["call"] * len(calls)
    if args.responses:
        from wl_stage.dataset import read_rows as read_responses
        responses = [r for r in read_responses(args.responses) if r.split == "dev" and r.role == "train"]
        graphs += [r.graph for r in responses]
        labels += [r.label for r in responses]
        groups += [r.scenario_id for r in responses]
        kinds += ["response"] * len(responses)
    if not graphs:
        print("no development training rows")
        return 1
    config = WLConfig()
    metrics: dict = {}
    for kind in ("call", "response"):
        idx = [i for i, k in enumerate(kinds) if k == kind]
        metrics[kind] = {"n_rows": len(idx), "harmful": sum(labels[i] for i in idx),
                         "empty_graphs": sum(graphs[i] is None for i in idx)}
    try:
        oof = [s.p for s in out_of_fold_wl(graphs, labels, groups, args.folds, config)]
        metrics["dev_oof_auroc"] = auroc(labels, oof)
        for kind in ("call", "response"):
            idx = [i for i, k in enumerate(kinds) if k == kind]
            if idx and 0 < sum(labels[i] for i in idx) < len(idx):
                metrics[kind]["dev_oof_auroc"] = auroc([labels[i] for i in idx], [oof[i] for i in idx])
    except ValueError as exc:
        metrics["dev_oof_error"] = str(exc)
    scorer = WLPathScorer(config).fit(graphs, labels, groups)
    manifest = artifact.save(scorer, args.root / args.name, name=args.name,
                             data_sha256=rowset.data_sha256,
                             provisional=rowset.provisional, metrics=metrics)
    print(json.dumps({k: manifest[k] for k in ("name", "model_sha256", "mode", "reason",
                                                "label_version", "provisional", "metrics")},
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
