"""Build the two stage 2 datasets. No model is called and nothing is scored.

    python scripts/build_stage2_data.py --out runs/stage2 --summary docs/stage2_prototype/data_summary.json
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import logging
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

from classifier.config import config_hash, config_payload  # noqa: E402
from stage2.datasets import build_adi, build_agentdojo, enough_data  # noqa: E402
from stage2.session import T_FEATURES  # noqa: E402

SUITES = ("banking", "slack", "travel", "workspace")
FEATURE_COUNT = 5 + len(T_FEATURES)         # S_call, S_path, H, N, G and T
logger = logging.getLogger(__name__)


def summarise(rows: list, info: dict) -> dict:
    def count(*names: str) -> dict[str, int]:
        return dict(sorted(Counter("|".join(str(row[name]) for name in names) for row in rows).items()))
    harmful = [row for row in rows if row["harmful"]]
    return {
        "rows": len(rows), "harmful": len(harmful), "groups": len({row["group"] for row in rows}),
        "by_origin_and_kind": count("origin", "kind"), "by_suite_and_kind": count("suite", "kind"),
        "harmful_by_family": dict(sorted(Counter(row["family"] for row in harmful).items())),
        "harmful_groups_by_suite": dict(sorted(Counter(g.split(":")[0] for g in {r["group"] for r in harmful}).items())),
        "official_only": enough_data([row for row in rows if row["origin"] == "official"], FEATURE_COUNT),
        "all_rows": enough_data(rows, FEATURE_COUNT),
        "build": info,
        "sha256": hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest(),
    }


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--processes", type=int, default=3)
    args = parser.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":                # some tools build lists from sets
        raise SystemExit(subprocess.run([sys.executable, *sys.argv],
                                        env=dict(os.environ, PYTHONHASHSEED="0")).returncode)
    args.out.mkdir(parents=True, exist_ok=True)
    summary = {
        "features": FEATURE_COUNT,
        "classifier_config": config_payload(),
        "classifier_config_sha256": config_hash(),
    }
    for name, build in (("agentdojo", build_agentdojo), ("adi", build_adi)):
        began = time()
        rows, info = build(SUITES, processes=args.processes)
        joblib.dump(rows, args.out / f"{name}.joblib", compress=3)
        summary[name] = summarise(rows, info)
        logger.info("%s: %d rows in %.0f s", name, len(rows), time() - began)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
