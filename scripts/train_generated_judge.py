"""Train the generated-data Stage 2 judge only when the project's data checks pass."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "agentdojo" / "src")]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--inputs", default="v3")
    args = ap.parse_args()
    import joblib
    from stage2.datasets import enough_data
    from stage2.models import INPUTS

    rows = joblib.load(args.data)
    features = len([name for name in INPUTS[args.inputs] if not name.startswith("wl:")])
    check = enough_data(rows, features)
    print(json.dumps(check, indent=2))
    if not check["enough"]:
        print("training refused: generated labels do not meet the Stage 2 minimum data checks", file=sys.stderr)
        return 2
    from scripts.train_stage2 import main as train_main
    sys.argv = ["train_stage2.py", "--data", str(args.data), "--out", str(args.out), "--inputs", args.inputs]
    return train_main()


if __name__ == "__main__":
    raise SystemExit(main())
