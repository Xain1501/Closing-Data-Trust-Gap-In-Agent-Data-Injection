"""Validate the frozen cross-call dataset, optionally re-running every tool call."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import subprocess
import sys


def _restart_with_reproducible_environment() -> None:
    required = {"PYTHONUTF8": "1", "PYTHONHASHSEED": "0"}
    if sys.flags.utf8_mode == 1 and all(os.environ.get(key) == value for key, value in required.items()):
        return
    environment = dict(os.environ, **required)
    completed = subprocess.run(
        [sys.executable, "-X", "utf8", *sys.argv],
        env=environment,
        check=False,
    )
    raise SystemExit(completed.returncode)


def main() -> None:
    _restart_with_reproducible_environment()
    root = Path(__file__).resolve().parents[1]
    for path in (root / "src", root / "agentdojo" / "src", root / "scripts"):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))

    import argparse
    from crosscall_dataset import validate_crosscall_dataset

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=root / "data" / "crosscall")
    parser.add_argument(
        "--verify-tool-results",
        action="store_true",
        help="re-run every saved call using AgentDojo and compare raw outputs",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.info("validating cross-call dataset at %s", args.data)
    result = validate_crosscall_dataset(args.data, verify_tool_results=args.verify_tool_results)
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
