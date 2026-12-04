"""Train and save one stage 2 model for shadow mode. Offline; no AI requests.

    python scripts/train_stage2.py --data runs/stage2b/adi.joblib --out models/stage2/adi-lr

The model is the one Stage 2 B's fixed rules kept: LR on input set A ("all"), trained on
every row of one dataset with the comparison's own method. It is saved with its hashes
(see ``stage2.artifact``) and is never approved: it only runs in shadow mode. Add its
``model_sha256`` to ``models/stage2/model_hashes.json`` after the team has reviewed it;
the live run loads a model only if its hash is listed there.
"""
from __future__ import annotations

import argparse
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

from pipeline.code_version import run_metadata  # noqa: E402
from pipeline.gate_policy import policy_sha256  # noqa: E402
from stage2 import artifact  # noqa: E402
from stage2.datasets import enough_data  # noqa: E402
from stage2.models import INPUTS, xgb_settings  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, required=True, help="rows from build_stage2_data.py")
    parser.add_argument("--out", type=Path, required=True, help="new folder for the model")
    parser.add_argument("--model", choices=("lr", "xgboost"), default="lr")
    parser.add_argument("--max-held", type=float, default=None,
                        help="share of harmless training rows theta may hold (default: config "
                             "max_held). Use the false-alarm budget the model was selected at.")
    parser.add_argument("--inputs", choices=sorted(INPUTS), default="all",
                        help="input set (v3 / v3_graphs need rows from build_retrain_rows.py --v3)")
    parser.add_argument("--xgb-params", type=json.loads, default=None,
                        help='JSON of XGBClassifier settings to override, e.g. \'{"max_depth": 3}\'')
    args = parser.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        return subprocess.run([sys.executable, *sys.argv], env=dict(os.environ, PYTHONHASHSEED="0")).returncode
    if args.xgb_params is not None:
        if args.model != "xgboost":
            parser.error("--xgb-params needs --model xgboost")
        unknown = set(args.xgb_params) - set(xgb_settings())
        if not isinstance(args.xgb_params, dict) or unknown:
            parser.error(f"--xgb-params: unknown settings {sorted(unknown)}; known {sorted(xgb_settings())}")
    rows = joblib.load(args.data)
    missing = [name for name in INPUTS[args.inputs] if name not in ("n", "g") and not name.startswith("wl:")
               and name not in rows[0]["features"]]
    if missing:
        raise SystemExit(f"rows lack inputs of set {args.inputs!r}: {missing[:8]} "
                         "(rebuild with build_retrain_rows.py --v3?)")
    check = enough_data(rows, len(INPUTS[args.inputs]))
    rule = ("Stage 2 B fixed rules (PLAN_B.md): keep LR on input set A"
            if (args.model, args.inputs) == ("lr", "all") else f"trial: {args.model} on input set {args.inputs}")
    config = {"model": args.model, "inputs": args.inputs, "seed": 0, "dataset": args.data.stem,
              "rule": rule,
              "policy_sha256": policy_sha256(), "code_sha256": run_metadata()["code_sha256"],
              "rows": len(rows), "harmful": sum(bool(row["harmful"]) for row in rows),
              "enough_data": check}
    if args.model == "xgboost":
        config["xgb_params"] = xgb_settings(args.xgb_params)
    if args.max_held is not None:
        if not 0 < args.max_held < 1:
            raise SystemExit("--max-held must be between 0 and 1")
        config["max_held"] = args.max_held
    bundle = artifact.train(rows, model=args.model, inputs=args.inputs, seed=0,
                            xgb_params=args.xgb_params, max_held=args.max_held)
    manifest = artifact.save(bundle, args.out, data_files=[args.data], config=config)
    body = json.loads(manifest.read_text())
    print(json.dumps({"manifest": str(manifest), "model_sha256": body["model_sha256"],
                      "theta": body["theta"], "rows": len(rows)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
