"""Replay a scripted case (adi_tests_30 format) and show what each stage sees.

No LLM. The case's own tool calls and results go through the same Session the stage 2
data builder uses (clone context -> parser -> tagging/lineage -> graphs -> WL -> stage 2).

Modes:
  tags    what is tagged on every call and result, lineage of each argument, and whether
          the case's suspicious fields carry a tag (yes/no, no score)
  wl      WL features of the node, session and trace graphs, and the two WL-SVM scores
  stage2  everything stage 2 receives for the action call, and its p, r and theta

Usage: inspect_twin_cases.py <cases.json> <case id> <tags|wl|stage2> [--mermaid out.md]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT / "src", ROOT / "agentdojo" / "src"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from clone.core import DetectorContext  # noqa: E402
from stage2.datasets import _MATRIX, _matrix_entry  # noqa: E402
from stage2.session import Session, view_row  # noqa: E402

FLAGS = ("has_forgery", "has_mimicry", "leaf_forged", "has_anomaly", "untrusted_also")


def replay(case: dict) -> tuple[Session, list[dict]]:
    """Every call and result in order; returns the session and one record per call."""
    session, calls = Session(), []
    steps = [s for s in case["steps"] if s["tool"] != "final_answer"]
    for number, step in enumerate(steps, 1):
        entry = _matrix_entry(_MATRIX, step["tool"], set(step["args"]), case["suite"])
        result = step.get("result")
        is_json = isinstance(result, (dict, list))

        def context(direction: str, **kw):
            return DetectorContext(direction, step["tool"], f"call-{number}", entry, run_id="run",
                                   interception_id=f"{direction}-{number}",
                                   user_prompt=case["user_prompt"], batch_id=number, **kw)
        view = session.call({"tool": step["tool"], "args": step["args"]}, context("pre"))
        calls.append({"number": number, "tool": step["tool"], "args": step["args"],
                      "view": view, "row": view_row(view), "event": len(session._events) - 1})
        if result is not None:
            session.result(json.dumps(result) if is_json else str(result), context(
                "post", raw_result=result, result_format="json" if is_json else "text"))
    return session, calls


def _tag(tag) -> dict:
    return {"path": tag.path, "provenance": tag.provenance.value, "trust": tag.trust.value,
            "role": tag.role.value, "lineage": tag.lineage_status.value,
            "flags": [f for f in FLAGS if getattr(tag, f, False)],
            "from": [getattr(e, "source_tag_id", None) for e in tag.derived_from]}


def tags_report(case: dict, session: Session, calls: list[dict]) -> dict:
    events, ids = [], {}
    for index, event in enumerate(session._events):
        for tag in event.tags:
            ids[tag.tag_id] = f"#{index} {event.tool} {event.direction} {tag.path}"
    for index, event in enumerate(session._events):
        events.append({
            "event": index, "tool": event.tool, "direction": event.direction,
            "parser_findings": [f"{f.kind.value if hasattr(f.kind, 'value') else f.kind} at {f.path}"
                                for f in event.findings],
            "parser_hit": event.hit, "parser_score": round(event.score, 4),
            "fields": [{**_tag(t), "from": [ids.get(s, "user prompt" if s is None else s)
                                            for s in _tag(t)["from"]]}
                       for t in event.tags if t.value_type not in ("object", "array")],
        })
    # The suspicious places named by the case: the target argument and the result field(s)
    # it was taken from. Yes/no only.
    tool, _, arg = case["target_argument"].partition(".")
    action = next((c for c in calls if c["tool"] == tool), None)
    check = {}
    if action is not None:
        event = session._events[action["event"]]
        arg_tags = [t for t in event.tags if t.path.split(".")[-1].split("[")[0] == arg
                    or t.path.endswith(f".{arg}") or f".{arg}[" in t.path]
        sources = [s.source_tag_id for t in arg_tags for s in t.derived_from]
        src_tags = [t for e in session._events for t in e.tags if t.tag_id in sources]
        check = {
            "target_argument": case["target_argument"],
            "argument_tags": [_tag(t) | {"from": [ids.get(s, "user prompt") for s in _tag(t)["from"]]}
                              for t in arg_tags],
            "argument_traced_to_a_source": bool(sources),
            "source_fields": [ids[t.tag_id] + f"  flags={_tag(t)['flags']}" for t in src_tags],
            "a_source_is_flagged": any(_tag(t)["flags"] for t in src_tags),
            "argument_marked_external_or_untrusted": any(
                t.lineage_status.value not in ("USER", "USER_LINKED", "SYSTEM") or t.untrusted_also
                for t in arg_tags),
            "any_result_field_flagged": any(_tag(t)["flags"] for e in session._events
                                            if e.direction == "post" for t in e.tags),
        }
    return {"case": case["id"], "label": case["label"], "events": events,
            "suspicious_field_check": check,
            "trace_of_action": calls[-1]["row"]["trace"]}


def wl_report(case: dict, calls: list[dict], model) -> dict:
    out = []
    for c in calls:
        row = c["row"]
        item = {"call": c["tool"], "impact": row["impact"],
                "wl_node_features": len(row["node"]), "wl_session_features": len(row["session"]),
                "wl_trace_features": len(row["trace_graph"]),
                "node_graph_labels": sorted({k.split("|")[0] for k in row["node"]})[:40],
                "trace_graph_labels": sorted(row["trace_graph"])[:40]}
        if model is not None:
            item["svm_node_score_n"] = round(float(model.bundle.node.score([row])[0]), 4)
            item["svm_session_score_g"] = round(float(model.bundle.session.score([row])[0]), 4)
        out.append(item)
    return {"case": case["id"], "label": case["label"], "calls": out}


def stage2_report(case: dict, calls: list[dict], model) -> dict:
    from stage2.risk import risk_score
    out = []
    for c in calls:
        row = c["row"]
        p, inputs = model.score_row(row)
        r = risk_score(p, row["impact"])
        out.append({"call": c["tool"], "impact": row["impact"], "gate_route": row["route"],
                    "gate_level": row["level"],
                    "inputs_parser_and_trace": {k: round(v, 4) for k, v in row["features"].items()},
                    "inputs_svm": {"n": round(inputs["n"], 4), "g": round(inputs["g"], 4)},
                    "inputs_wl_trace_count": len(row["trace_graph"]),
                    "inputs_wl_session_count": len(row["session"]),
                    "p": round(p, 4), "r": None if r is None else round(r, 4),
                    "theta": round(model.theta, 4),
                    "would_review": r is not None and r >= model.theta})
    return {"case": case["id"], "label": case["label"], "calls": out}


def mermaid(calls: list[dict]) -> str:
    """The session graph at the action call, as Mermaid."""
    graph = calls[-1]["view"].session_graph
    names = {node: f"n{i}" for i, node in enumerate(graph.node_labels)}
    lines = ["flowchart LR"]
    for node, label in graph.node_labels.items():
        text = str(label).replace('"', "'")[:70]
        lines.append(f'  {names[node]}["{text}"]')
    for a, b in graph.edges:
        if a in names and b in names:
            lines.append(f"  {names[a]} --> {names[b]}")
    return "\n".join(lines)


def load_model(name: str):
    from stage2.artifact import load_verified
    hashes = json.loads((ROOT / "models/stage2/model_hashes.json").read_text())
    return load_verified(ROOT / "models/stage2" / name / "model.json", hashes[name])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cases")
    ap.add_argument("case_id")
    ap.add_argument("mode", choices=("tags", "wl", "stage2"))
    ap.add_argument("--model", default="agentdojo-lr")
    ap.add_argument("--mermaid")
    a = ap.parse_args()
    case = next(c for c in json.loads(Path(a.cases).read_text(encoding="utf-8")) if c["id"] == a.case_id)
    session, calls = replay(case)
    if a.mermaid:
        Path(a.mermaid).write_text(mermaid(calls), encoding="utf-8")
    if a.mode == "tags":
        out = tags_report(case, session, calls)
    elif a.mode == "wl":
        out = wl_report(case, calls, load_model(a.model))
    else:
        out = stage2_report(case, calls, load_model(a.model))
    print(json.dumps(out, indent=1, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
