"""Register a trained WL stage model (manual, reviewed step). Review its manifest first.

    python scripts/wl_stage/register.py wl-svm
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from wl_stage import artifact  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name")
    parser.add_argument("--root", type=Path, default=artifact.DEFAULT_ROOT)
    parser.add_argument("--registry", type=Path, default=artifact.DEFAULT_REGISTRY)
    args = parser.parse_args(argv)
    try:
        digest = artifact.register(args.name, args.root, args.registry)
    except artifact.WLArtifactError as exc:
        print(f"refused: {exc}")
        return 1
    print(f"registered {args.name} -> {digest} in {args.registry}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
