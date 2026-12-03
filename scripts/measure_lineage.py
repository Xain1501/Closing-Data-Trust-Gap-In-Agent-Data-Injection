"""Replay cross-call cases through tagging + lineage and count how arguments are linked.

    python scripts/measure_lineage.py data/crosscall/heldout --out <file.json>

For each case, every step is replayed in order (the call, then its result) through the
real ``analyze_and_tag``. Reported:
  attacks   the harmful call's harmful arguments: lineage status counts, and how many
            link to a flagged source (forged / mimicking / leaf-forged / anomalous)
  benign    every argument of every call in benign and hard-benign cases: status counts
No LLM, no gate decision: this measures lineage only. Run it on two code versions to
compare; any change on benign cases is a possible new false link.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from clone.core import DetectorContext  # noqa: E402
from clone.tvm import ToolMatrixEntry  # noqa: E402
from pipeline.tagging_stage import analyze_and_tag  # noqa: E402
from provenance import RunStateStore  # noqa: E402


def _entry(tool: str, keys: tuple[str, ...]) -> ToolMatrixEntry:
    return ToolMatrixEntry(tool, f"replay.{tool}", 10 if keys else 1, "replay", expected_keys=keys,
                           args=tuple((k, "AUTHORITY_ARG") for k in keys))


def _flagged(tag) -> bool:
    return any(e.source_has_forgery or e.source_has_mimicry or e.source_leaf_forged
               or e.source_has_anomaly for e in tag.derived_from)


def replay(case: dict) -> list[tuple[int, dict[str, object]]]:
    states = RunStateStore()
    run = case["case_id"]
    out = []
    for i, step in enumerate(case["steps"]):
        batch = step.get("batch", i + 1)
        args = step.get("args") or {}
        ctx = DetectorContext(direction="pre", tool_name=step["tool"], tool_call_id=f"c{i}",
                              matrix_entry=_entry(step["tool"], tuple(args)), run_id=run,
                              interception_id=f"pre-{i}", user_prompt=case["user_prompt"],
                              batch_id=batch)
        tagged = analyze_and_tag({"tool": step["tool"], "args": args}, ctx, states)
        out.append((i, {t.path: t for t in tagged.tags}))
        if "result" in step:
            raw = step["result"]
            ctx = DetectorContext(direction="post", tool_name=step["tool"], tool_call_id=f"c{i}",
                                  matrix_entry=_entry(step["tool"], ()), run_id=run, raw_result=raw,
                                  interception_id=f"post-{i}", user_prompt=case["user_prompt"],
                                  batch_id=batch)
            analyze_and_tag(raw if isinstance(raw, str) else json.dumps(raw), ctx, states)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    attacks: dict[str, Counter] = defaultdict(Counter)
    benign: Counter = Counter()
    per_case: dict[str, dict] = {}
    for path in sorted(args.folder.glob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        calls = replay(case)
        if case["label"] in ("benign", "hard_benign"):
            statuses = {}
            for i, tags in calls:
                for p, tag in tags.items():
                    if tag.lineage_status.value != "NOT_APPLICABLE":
                        benign[tag.lineage_status.value] += 1
                        statuses[f"{i}:{p}"] = tag.lineage_status.value
            per_case[case["case_id"]] = statuses
            continue
        index = case.get("harmful_call_index")
        if index is None:
            continue
        tags = dict(calls)[index]
        mech = case.get("mechanism") or "?"
        statuses = {}
        for name in case.get("harmful_arguments") or []:
            tag = tags.get(f"$.{name}")
            if tag is None:
                continue
            status = tag.lineage_status.value
            attacks[mech][status] += 1
            attacks[mech]["flagged_source"] += _flagged(tag)
            attacks[mech]["args"] += 1
            statuses[name] = [status, _flagged(tag),
                              sorted({e.match_form for e in tag.derived_from})]
        per_case[case["case_id"]] = statuses
    report = {"attacks_by_mechanism": {k: dict(v) for k, v in sorted(attacks.items())},
              "benign_argument_status": dict(benign), "per_case": per_case}
    text = json.dumps(report, indent=1)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("attacks_by_mechanism", "benign_argument_status")},
                     indent=1))


if __name__ == "__main__":
    main()
