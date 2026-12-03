"""Build src/parser/shape_baseline.json from the benign traces.

Usage: python scripts/build_shape_baseline.py [trace_dir ...] [--out FILE] [--merge]
Default trace dir: tests/fixtures/traces/benign. Pass extra benign trace dirs (for example
captured clean live runs of this deployment) to cover tools the fixtures lack; ``--merge``
extends the existing baseline instead of replacing it; ``--out`` defaults to the configured
``DetectorSettings.shape_baseline_path`` (else src/parser/shape_baseline.json). Only
benign traces may be used: an attack trace in the baseline widens the normal range. Each post-hop result is walked with
the skeleton builder (text results are one field "$"); for every string field the
largest shape seen per tool and field pattern is kept.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
logger = logging.getLogger(__name__)
sys.path.insert(0, str(ROOT / "src"))

from parser.anomaly import configured_baseline_path, field_key, shape, update_baseline  # noqa: E402
from parser.skeleton import build_skeleton  # noqa: E402


def build(dirs: list[Path], start: dict[str, dict[str, int]] | None = None) -> dict[str, dict[str, int]]:
    baseline: dict[str, dict[str, int]] = {k: dict(v) for k, v in (start or {}).items()}
    for folder in dirs:
        for path in sorted(folder.rglob("*.json")):
            trace = json.loads(path.read_text(encoding="utf-8"))
            for event in trace.get("events", []):
                if event.get("direction") != "post":
                    continue
                tool, raw = event.get("tool_name"), event.get("raw_result")
                if isinstance(raw, str):
                    update_baseline(baseline, field_key(tool, "$"), shape(raw))
                    continue
                sk = build_skeleton(raw)
                for leaf in sk.string_leaves:
                    update_baseline(baseline, field_key(tool, leaf.path), shape(leaf.value))
    return dict(sorted(baseline.items()))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="*", type=Path)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--merge", action="store_true")
    args = ap.parse_args()
    out = args.out or configured_baseline_path()
    dirs = args.dirs or [ROOT / "tests/fixtures/traces/benign"]
    start = json.loads(out.read_text(encoding="utf-8")) if args.merge and out.exists() else None
    baseline = build(dirs, start)
    out.write_text(json.dumps(baseline, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    tools = sorted({k.split("|", 1)[0] for k in baseline})
    logger.info("%s field patterns, %s tools -> %s", len(baseline), len(tools), out)


if __name__ == "__main__":
    main()
