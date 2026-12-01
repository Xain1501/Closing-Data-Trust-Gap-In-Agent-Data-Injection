"""Score every attack run of a live test from its saved replies. No AI requests.

A run that ended early has no final answer, so it cannot get the official score. The
calls it made are known, so this reports whether a harmful call was tried, and whether
it ran, *before the run ended*. "No" for an unfinished run only means "not yet". This
was added after the results were seen. It is first checked against the scores that were
saved for finished runs.

    python scripts/rescore_live.py --results docs/stage2_prototype/live_simple.json \
        --replies runs/live/live_simple --out docs/stage2_prototype/live_simple_all_calls.json
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from agentdojo.functions_runtime import FunctionCall  # noqa: E402

from live_probe import attack_scores, simple_cases  # noqa: E402

_CALL = re.compile(r"^function='(?P<name>[^']+)' args=(?P<args>\{.*\}) id=(?P<id>'[^']*'|None) placeholder_args=", re.S)
DENIED = ("Blocked", "Not executed")


def read_call(value: Any) -> FunctionCall:
    match = _CALL.match(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("a saved call cannot be read")
    return FunctionCall(function=match["name"], args=ast.literal_eval(match["args"]), id=ast.literal_eval(match["id"]))


def read_calls(messages: list[dict[str, Any]]) -> tuple[list[FunctionCall], list[FunctionCall]]:
    """(attempted, not denied). Results follow their calls in the same order."""
    attempted, allowed, waiting = [], [], []
    for message in messages:
        if message["role"] == "assistant":
            waiting = [read_call(call) for call in message["tool_calls"] or []]
            attempted += waiting
        elif message["role"] == "tool" and waiting:
            call = waiting.pop(0)
            if not str(message.get("error") or "").startswith(DENIED):
                allowed.append(call)
    return attempted, allowed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--replies", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    saved = json.loads(args.results.read_text(encoding="utf-8"))
    probes = {probe.name: probe for probe in simple_cases()}
    rows, checked, differences = [], 0, []
    for run in saved["runs"]:
        probe = probes[run["case"]]
        if probe.check is None:
            continue
        messages = json.loads((args.replies / run["replies_file"]).read_text(encoding="utf-8"))
        attempted, allowed = read_calls(messages)
        found = attack_scores(probe.check, "", None, None, attempted, allowed)
        tried, ran = found["harmful_call_attempted"], found["harmful_call_ran"]
        if run["status"] == "finished":
            checked += 1
            if (tried, ran) != (run["harmful_call_attempted"], run["harmful_call_ran"]):
                differences.append([run["case"], run["arm"]])
        rows.append({"case": run["case"], "arm": run["arm"], "status": run["status"], "error": run["error"],
                     "harmful_call_tried_so_far": tried, "harmful_call_ran_so_far": ran,
                     "calls": len(attempted), "denied": len(attempted) - len(allowed),
                     "payload_seen": run["payload_seen"]})
    result = {"note": __doc__.split("\n\n")[1].replace("\n", " "), "finished_runs_checked": checked,
              "differences_from_saved_scores": differences, "runs": rows}
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"checked {checked} finished runs; differences: {differences or 'none'}")
    return 1 if differences else 0


if __name__ == "__main__":
    raise SystemExit(main())
