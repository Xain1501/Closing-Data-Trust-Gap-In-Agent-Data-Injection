"""Register a trained artifact in the hash registry (manual, reviewed step; PLAN 12).

    python scripts/xgb_stage2/register.py v0 --root models/xgboost_stage2

Refused for a provisional model and on any hash mismatch. Review the manifest first.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from XGBoostStage2 import artifact  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name")
    parser.add_argument("--root", type=Path, default=ROOT / "models" / "xgboost_stage2")
    parser.add_argument("--registry", type=Path, default=artifact.DEFAULT_REGISTRY)
    args = parser.parse_args(argv)
    try:
        digest = artifact.register(args.name, args.root, args.registry)
    except artifact.ArtifactError as exc:
        print(f"refused: {exc}")
        return 1
    print(f"registered {args.name} -> {digest} in {args.registry}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
