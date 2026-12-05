"""Preflight the Stage 2 runtime, then launch Streamlit using this same interpreter."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    if sys.version_info[:2] != (3, 13):
        print(f"Python 3.13 is required; found {sys.version.split()[0]}.", file=sys.stderr)
        return 2

    missing = [name for name in ("streamlit", "pandas", "altair", "pyarrow")
               if importlib.util.find_spec(name) is None]
    if missing:
        print("Dashboard packages are missing: " + ", ".join(missing)
              + ". Install dashboard/requirements.txt in .venv-py313.", file=sys.stderr)
        return 2

    sys.path[:0] = [str(ROOT / "src"), str(ROOT / "agentdojo" / "src")]
    try:
        import numpy
        from pipeline.factory import DEFAULT_STAGE2_MODEL, stage2_model_identity

        identity = stage2_model_identity(DEFAULT_STAGE2_MODEL)
    except Exception as error:
        print(f"Stage 2 preflight failed: {type(error).__name__}: {error}", file=sys.stderr)
        return 2

    print(f"Preflight passed: Python {sys.version.split()[0]}, NumPy {numpy.__version__}, "
          f"Stage 2 {identity.get('name', 'no registered model (judge fails closed)')} "
          f"({identity.get('model_sha256', '')[:12]}), XGBoost judge.",
          flush=True)
    if sys.argv[1:] == ["--check"]:
        return 0
    return subprocess.call(
        [sys.executable, "-m", "streamlit", "run", str(ROOT / "dashboard" / "app.py")],
        cwd=ROOT,
    )


if __name__ == "__main__":
    raise SystemExit(main())
