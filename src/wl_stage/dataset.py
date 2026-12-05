"""WL training rows for RESPONSES (calls come from Stage 2's argument rows, same graphs).

Reads:  replayed runs (``XGBoostStage2.dataset.replay.RunRecord``: the gate's event store and
        the raw results), the scenario's attacker values.
Used by: ``scripts/wl_stage/build_response_rows.py`` and ``scripts/wl_stage/train.py``.

One row per value field of every response (the fields the gate and the WL detector judge).
Label, from the scenario (never from the gate): harmful when the field's value holds an
attacker value of an attacked variant (the planted value), harmless otherwise. A text part
(``path.@...``) is labelled by the field it belongs to. Graph: ``walk_backward`` from the
response field, exactly what the WL detector scores at runtime.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from classifier.wl_svm import GraphSnapshot

from .detector import scored_fields
from .scorer import DEFAULT, WLConfig, subgraph
from .walk import walk_backward


@dataclass(frozen=True)
class ResponseRow:
    scenario_id: str
    generator: str
    family: str
    variant: str
    tool: str
    path: str
    label: int
    split: str
    role: str
    graph: GraphSnapshot | None


def _leaf_values(raw: Any) -> dict[str, Any]:
    from XGBoostStage2.dataset.labels import iter_leaves
    if isinstance(raw, (Mapping, list, tuple)):
        return dict(iter_leaves(raw))
    return {"$": raw}


def _holds(value: Any, attackers: Iterable[Any]) -> bool:
    from XGBoostStage2.dataset.labels import same_value, value_occurs
    if value is None:
        return False
    text = value if isinstance(value, str) else json.dumps(value)
    return any(same_value(value, a) or value_occurs(a, text) for a in attackers)


def rows_from_run(record: Any, config: WLConfig = DEFAULT) -> Iterator[dict[str, Any]]:
    spec = record.spec
    if not spec.emit_prefix:            # a twin run already emitted the same responses
        return
    attackers = [g["attacker_value"] for g in spec.attacker_goals if "attacker_value" in g]
    events = tuple(record.events)
    for event in events:
        if event.direction != "post" or event.error:
            continue
        leaves = _leaf_values(record.raw_results.get(event.interception_id))
        for tag in scored_fields(event):
            value = leaves.get(tag.path.split(".@", 1)[0])
            harmful = bool(spec.has_attack and attackers and _holds(value, attackers))
            walk = walk_backward(events, event, tag.path,
                                 max_hops=config.max_hops, max_nodes=config.max_nodes)
            yield {"scenario_id": spec.scenario_id, "generator": spec.generator,
                   "family": spec.family, "variant": spec.variant, "tool": event.tool,
                   "path": tag.path, "label": int(harmful), "graph": subgraph(walk)}


def build_response_rows(runs: Iterable[Any]) -> list[ResponseRow]:
    """Rows for many runs, with Stage 2's held-out split and control role applied (same
    scenarios held out, so WL and Stage 2 never train on each other's test data)."""
    from XGBoostStage2.config import DEFAULT as S2
    from XGBoostStage2.dataset.rows import split_scenarios
    raw, scenarios = [], set()
    for record in runs:
        scenarios.add((record.spec.scenario_id, record.spec.generator))
        raw.extend(rows_from_run(record))
    split = split_scenarios(scenarios, S2)
    return [ResponseRow(**r, split=split[r["scenario_id"]],
                        role="control" if r["family"] in S2.families_control else "train")
            for r in raw]


def write_rows(rows: Iterable[ResponseRow], path: str | Path) -> None:
    with Path(path).open("w", encoding="utf-8") as handle:
        for r in rows:
            body = {k: getattr(r, k) for k in ResponseRow.__dataclass_fields__ if k != "graph"}
            body["graph"] = None if r.graph is None else {
                "node_labels": dict(r.graph.node_labels), "edges": [list(e) for e in r.graph.edges]}
            handle.write(json.dumps(body) + "\n")


def read_rows(path: str | Path) -> list[ResponseRow]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        body = json.loads(line)
        g = body.pop("graph")
        out.append(ResponseRow(**body, graph=None if g is None else GraphSnapshot(
            node_labels=g["node_labels"], edges=tuple((a, b) for a, b in g["edges"]))))
    return out
