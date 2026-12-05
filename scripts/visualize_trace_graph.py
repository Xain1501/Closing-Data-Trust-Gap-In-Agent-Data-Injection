"""Render a complete trace as a self-contained, interactive node-link graph."""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import logging
import re
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from classifier.graph_dataset import _events, _trace_graph  # noqa: E402
from clone.tvm import load_tool_matrix  # noqa: E402

_EVENT_NODE = re.compile(r"^event:(\d+):(.*)$")


def _safe_json(value: Any) -> str:
    """Keep attacker-controlled trace strings inert inside the script element."""
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _event_index(node_id: str) -> int | None:
    match = _EVENT_NODE.match(node_id)
    return int(match.group(1)) if match else None


def _normalize_path(path: str) -> str:
    path = path.split(".@", 1)[0]
    path = re.sub(r"\[\d+\]", "[*]", path)
    return re.sub(r'\[(?:"[^"]*"|\'[^\']*\')\]', '["*"]', path)


def _node_kind(label: str) -> str:
    if label.startswith("finding:"):
        return "finding"
    if label.startswith("rel:"):
        return "relation"
    if label.startswith("source:"):
        return "source"
    if label.startswith(("T:", "UT:")):
        return "field"
    return "other"


def _color(kind: str, label: str) -> str:
    if kind == "finding":
        return "#df5b55"
    if kind == "relation":
        return "#8059ad"
    if kind == "source":
        return "#4585b5"
    if label.startswith("T:"):
        return "#4e9560"
    if label.startswith("UT:"):
        return "#d39a2e"
    return "#7b8794"


def _display_name(node_id: str, label: str) -> str:
    match = _EVENT_NODE.match(node_id)
    if match and _node_kind(label) == "field":
        path = match.group(2)
        if path == "$":
            direction = next(
                (part.split("=", 1)[1] for part in label.split(":") if part.startswith("direction=")),
                "unknown",
            )
            return "Tool call" if direction == "pre" else "Tool result"
        item_path = path.startswith("$[*].")
        if item_path:
            path = path[len("$[*]."):]
        path = path.replace("$[*]", "items[]").replace('["*"]', "[key]")
        path = path.lstrip("$.")
        if item_path:
            path += "[]"
        return path or "Field"
    if label.startswith("finding:"):
        return "Finding: " + label.split(":", 1)[1].replace("_", " ")
    if label.startswith("rel:"):
        return "Mimicry link" if "mimics" in label else "Mention link"
    if label.startswith("source:"):
        return "External source" if "EXTERNAL" in label else "Lineage source"
    return label


def _summarize_graph(
    labels: dict[str, str], raw_edges: list[Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Collapse repeated array and parser-token nodes into readable graph nodes."""
    valid_edges = [
        (str(edge[0]), str(edge[1]))
        for edge in raw_edges
        if isinstance(edge, (list, tuple))
        and len(edge) == 2
        and str(edge[0]) in labels
        and str(edge[1]) in labels
    ]
    canonical: dict[str, str] = {}
    relation_nodes: list[str] = []
    for node_id, label in labels.items():
        match = _EVENT_NODE.match(node_id)
        kind = _node_kind(label)
        if kind == "relation":
            relation_nodes.append(node_id)
        elif kind == "field" and match:
            canonical[node_id] = f"event:{match.group(1)}:{_normalize_path(match.group(2))}"
        elif kind == "finding" and match:
            finding_kind = label.split(":", 1)[1]
            canonical[node_id] = f"event:{match.group(1)}:finding:{finding_kind}"
        elif kind == "source":
            canonical[node_id] = f"source:{label}"
        else:
            canonical[node_id] = node_id

    for node_id in relation_nodes:
        incoming = sorted({
            canonical[source]
            for source, target in valid_edges
            if target == node_id and source in canonical
        })
        outgoing = sorted({
            canonical[target]
            for source, target in valid_edges
            if source == node_id and target in canonical
        })
        relation_kind = labels[node_id].split(":", 1)[1]
        if incoming and outgoing:
            canonical[node_id] = f"relation:{relation_kind}:{incoming[0]}=>{outgoing[0]}"
        else:
            canonical[node_id] = f"relation:{relation_kind}"

    aggregates: dict[str, dict[str, Any]] = {}
    raw_to_summary: dict[str, str] = {}
    for node_id, label in labels.items():
        summary_id = canonical[node_id]
        raw_to_summary[node_id] = summary_id
        item = aggregates.setdefault(summary_id, {
            "id": summary_id,
            "kind": _node_kind(label),
            "labelCounts": {},
            "memberCount": 0,
            "event": _event_index(summary_id),
        })
        item["memberCount"] += 1
        item["labelCounts"][label] = item["labelCounts"].get(label, 0) + 1

    edge_counts: dict[tuple[str, str], int] = {}
    for source, target in valid_edges:
        left, right = raw_to_summary[source], raw_to_summary[target]
        if left == right:
            continue
        edge_counts[(left, right)] = edge_counts.get((left, right), 0) + 1

    summarized_edges: list[dict[str, Any]] = []
    for (source, target), count in edge_counts.items():
        source_node, target_node = aggregates[source], aggregates[target]
        if target_node["kind"] == "finding":
            edge_kind = "finding"
        elif "relation" in (source_node["kind"], target_node["kind"]):
            edge_kind = "relation"
        elif source_node["kind"] == "source" or source_node["event"] != target_node["event"]:
            edge_kind = "lineage"
        else:
            edge_kind = "structure"
        summarized_edges.append({
            "from": source,
            "to": target,
            "kind": edge_kind,
            "memberCount": count,
        })

    event_assignment = _event_assignments(
        list(aggregates),
        [(edge["from"], edge["to"]) for edge in summarized_edges],
    )
    nodes: list[dict[str, Any]] = []
    for node_id, item in aggregates.items():
        variants = [
            {"label": label, "count": count}
            for label, count in sorted(
                item["labelCounts"].items(), key=lambda pair: (-pair[1], pair[0])
            )
        ]
        labels_for_node = list(item["labelCounts"])
        lead_label = variants[0]["label"]
        label_fingerprint = hashlib.sha256(
            json.dumps(
                sorted(item["labelCounts"].items()),
                ensure_ascii=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        kinds = {label.split(":", 1)[0] for label in labels_for_node}
        if item["kind"] == "field":
            color_label = lead_label
            if "T" in kinds and "UT" in kinds:
                color_label = "MIXED"
        else:
            color_label = lead_label
        path_match = _EVENT_NODE.match(node_id)
        if item["kind"] == "field" and path_match:
            safe_path = path_match.group(2)
        else:
            safe_path = None
        nodes.append({
            "id": node_id,
            "label": lead_label if len(variants) == 1 else f"{len(variants)} label variants",
            "kind": item["kind"],
            "color": "#8d69a8" if color_label == "MIXED" else _color(item["kind"], color_label),
            "display": _display_name(node_id, lead_label),
            "event": event_assignment[node_id],
            "memberCount": item["memberCount"],
            "labelVariants": variants[:12],
            "labelFingerprint": label_fingerprint,
            "path": safe_path,
        })
    return nodes, summarized_edges


def _compare_graphs(
    attack_nodes: list[dict[str, Any]],
    attack_edges: list[dict[str, Any]],
    clean_nodes: list[dict[str, Any]],
    clean_edges: list[dict[str, Any]],
) -> dict[str, int]:
    """Mark changes against a matched clean trace and retain clean-only evidence."""
    clean_by_id = {node["id"]: node for node in clean_nodes}
    attack_ids = {node["id"] for node in attack_nodes}
    changed_nodes = 0
    attack_only_nodes = 0
    for node in attack_nodes:
        clean = clean_by_id.get(node["id"])
        if clean is None:
            node["change"] = "attack-only"
            node["cleanLabelVariants"] = []
            node["cleanMemberCount"] = 0
            attack_only_nodes += 1
            continue
        node["cleanLabelVariants"] = clean["labelVariants"]
        node["cleanMemberCount"] = clean["memberCount"]
        node["change"] = (
            "changed"
            if node.get("labelFingerprint", node["labelVariants"])
            != clean.get("labelFingerprint", clean["labelVariants"])
            or node["memberCount"] != clean["memberCount"]
            else "same"
        )
        if node["change"] == "changed":
            changed_nodes += 1
    clean_only_nodes = 0
    for node in clean_nodes:
        if node["id"] in attack_ids:
            continue
        clean_only = dict(node)
        clean_only["change"] = "clean-only"
        clean_only["cleanLabelVariants"] = node["labelVariants"]
        clean_only["cleanMemberCount"] = node["memberCount"]
        clean_only["attackLabelVariants"] = []
        attack_nodes.append(clean_only)
        clean_only_nodes += 1

    clean_by_edge = {
        (edge["from"], edge["to"]): edge
        for edge in clean_edges
    }
    attack_edge_keys = set()
    attack_only_edges = 0
    changed_edges = 0
    for edge in attack_edges:
        key = (edge["from"], edge["to"])
        attack_edge_keys.add(key)
        clean = clean_by_edge.get(key)
        if clean is None:
            edge["change"] = "attack-only"
            attack_only_edges += 1
            continue
        edge["change"] = (
            "changed"
            if edge["kind"] != clean["kind"]
            or edge["memberCount"] != clean["memberCount"]
            else "same"
        )
        edge["cleanKind"] = clean["kind"]
        edge["cleanMemberCount"] = clean["memberCount"]
        if edge["change"] == "changed":
            changed_edges += 1
    clean_only_edges = 0
    for edge in clean_edges:
        if (edge["from"], edge["to"]) in attack_edge_keys:
            continue
        clean_only = dict(edge)
        clean_only["change"] = "clean-only"
        attack_edges.append(clean_only)
        clean_only_edges += 1
    return {
        "changedNodes": changed_nodes,
        "attackOnlyNodes": attack_only_nodes,
        "cleanOnlyNodes": clean_only_nodes,
        "changedEdges": changed_edges,
        "attackOnlyEdges": attack_only_edges,
        "cleanOnlyEdges": clean_only_edges,
    }


def _event_assignments(
    node_ids: list[str], edges: list[tuple[str, str]]
) -> dict[str, int]:
    """Associate evidence nodes with the event clusters they connect to."""
    assignments = {
        node_id: event_index
        for node_id in node_ids
        if (event_index := _event_index(node_id)) is not None
    }
    neighbors: dict[str, set[str]] = {node_id: set() for node_id in node_ids}
    for source, target in edges:
        neighbors[source].add(target)
        neighbors[target].add(source)
    for _ in range(3):
        for node_id in node_ids:
            if node_id in assignments:
                continue
            connected = [
                assignments[neighbor]
                for neighbor in neighbors[node_id]
                if neighbor in assignments
            ]
            if connected:
                assignments[node_id] = round(sum(connected) / len(connected))
    for node_id in node_ids:
        assignments.setdefault(node_id, 0)
    return assignments


def _comparison_story(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    events: list[dict[str, Any]],
) -> str:
    nodes_by_id = {node["id"]: node for node in nodes}
    events_by_index = {event["index"]: event for event in events}
    for target in nodes:
        if target.get("change") != "changed" or target.get("kind") != "field":
            continue
        attack_labels = [item["label"] for item in target["labelVariants"]]
        authority_labels = [
            label.split(":")
            for label in attack_labels
            if len(label.split(":")) > 3
            and label.split(":")[2] == "AUTHORITY_ARG"
            and label.split(":")[3] == "EXTERNAL_LINK"
        ]
        if not authority_labels:
            continue
        baseline_labels = [
            item["label"].split(":")
            for item in target.get("cleanLabelVariants", [])
        ]
        baseline_lineage = sorted({
            parts[3]
            for parts in baseline_labels
            if len(parts) > 3 and parts[2] == "AUTHORITY_ARG"
        })
        for edge in edges:
            if edge.get("to") != target["id"] or edge.get("kind") != "lineage":
                continue
            source = nodes_by_id.get(edge["from"])
            if source is None or source["event"] == target["event"]:
                continue
            source_event = events_by_index.get(source["event"])
            target_event = events_by_index.get(target["event"])
            if not source_event or not target_event:
                continue
            before = ", ".join(baseline_lineage) or "no linked authority argument"
            return (
                f"Observed lineage: Event {source_event['index'] + 1} "
                f"{source_event['tool']} result flows to Event "
                f"{target_event['index'] + 1} {target_event['tool']} "
                f"{target.get('path') or target['display']}. Attack label: "
                f"EXTERNAL_LINK; matched clean label: {before}."
            )
    return (
        f"Compared with the matched clean trace, the injected trace has "
        f"{sum(node.get('change') == 'changed' for node in nodes)} changed fields "
        f"and {sum(edge.get('change') == 'attack-only' for edge in edges)} attack-only links."
    )


def render_graph_html(
    graph: dict[str, Any],
    events: list[dict[str, Any]],
    *,
    title: str,
    trace_name: str,
    clean_graph: dict[str, Any] | None = None,
    comparison_info: dict[str, Any] | None = None,
    trace_summary: str | None = None,
) -> str:
    """Return a self-contained, force-directed canvas view of a trace graph."""
    raw_labels = graph.get("node_labels")
    raw_edges = graph.get("edges")
    if not isinstance(raw_labels, dict) or not isinstance(raw_edges, list):
        raise ValueError("graph must contain node_labels and edges")
    labels = {str(node): str(label) for node, label in raw_labels.items()}
    if not labels:
        raise ValueError("graph contains no nodes to render")
    node_data, edge_data = _summarize_graph(labels, raw_edges)
    comparison = None
    if clean_graph is not None:
        clean_labels = clean_graph.get("node_labels")
        clean_raw_edges = clean_graph.get("edges")
        if not isinstance(clean_labels, dict) or not isinstance(clean_raw_edges, list):
            raise ValueError("clean_graph must contain node_labels and edges")
        clean_node_data, clean_edge_data = _summarize_graph(
            {str(node): str(label) for node, label in clean_labels.items()},
            clean_raw_edges,
        )
        comparison = _compare_graphs(
            node_data, edge_data, clean_node_data, clean_edge_data
        )
        comparison.update(comparison_info or {})

    event_info = {
        int(item["event_index"]): item
        for item in events
        if isinstance(item.get("event_index"), int)
    }

    event_data = []
    for index in sorted({node["event"] for node in node_data} | set(event_info)):
        info = event_info.get(index, {})
        event_data.append({
            "index": index,
            "name": f"Event {index + 1}",
            "direction": str(info.get("direction", "unknown")).upper(),
            "tool": str(info.get("tool_name", "tool metadata unavailable")),
            "call": str(info.get("tool_call_id", "n/a")),
            "batch": str(info.get("batch_id", "n/a")),
        })
    if comparison is not None:
        comparison["story"] = _comparison_story(node_data, edge_data, event_data)

    data = _safe_json({
        "nodes": node_data,
        "edges": edge_data,
        "events": event_data,
        "rawNodeCount": len(labels),
        "comparison": comparison,
        "traceSummary": trace_summary,
    })
    page = _HTML.replace("__TITLE__", html.escape(title))
    page = page.replace("__TRACE__", html.escape(trace_name))
    return page.replace("__DATA__", data)


_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; color: #202a35; background: #f5f7fa; font: 14px/1.45 "Segoe UI", Arial, sans-serif; }
header, .toolbar, .legend { padding: 12px 20px; background: #fff; border-bottom: 1px solid #dfe4ea; }
h1 { margin: 0; font-size: 20px; }
.meta { margin-top: 3px; color: #647181; font-size: 12px; }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 9px; }
input { min-width: 250px; padding: 8px; border: 1px solid #aeb8c4; border-radius: 5px; }
button { padding: 7px 10px; border: 1px solid #b7c1cc; border-radius: 5px; background: white; cursor: pointer; }
button:hover { background: #edf3fa; }
.counts { color: #536171; margin-left: 8px; }
.story { padding: 9px 20px; color: #263445; background: #fff7e8; border-bottom: 1px solid #ead8b4; font-size: 13px; font-weight: 600; }
.story-detail { margin-top: 3px; font-weight: 400; }
.legend { display: flex; flex-wrap: wrap; align-items: center; gap: 14px; color: #465362; font-size: 12px; }
.key { display: inline-flex; align-items: center; gap: 5px; }
.dot { width: 11px; height: 11px; border-radius: 50%; display: inline-block; }
.delta-dot { width: 11px; height: 11px; border: 2px solid #bd3b2a; border-radius: 50%; display: inline-block; }
.line-key { width: 20px; border-top: 2px solid #778391; display: inline-block; }
.line-key.dashed { border-top-style: dashed; border-color: #31806d; }
.line-key.attack-only { border-color: #bd3b2a; border-top-width: 3px; border-top-style: dashed; }
.line-key.clean-only { border-color: #3274a1; border-top-style: dashed; }
.layout { display: grid; grid-template-columns: minmax(0, 1fr) 300px; min-height: calc(100vh - 150px); }
.stage { position: relative; min-width: 0; padding: 10px; }
canvas { width: 100%; height: min(74vh, 820px); min-height: 520px; display: block; background: #fff; border: 1px solid #dbe1e8; border-radius: 7px; cursor: grab; touch-action: none; }
canvas.dragging { cursor: grabbing; }
aside { min-height: 0; max-height: min(74vh, 820px); padding: 16px; background: #fff; border-left: 1px solid #dfe4ea; overflow-y: auto; overflow-wrap: anywhere; }
aside h2 { margin: 0 0 8px; font-size: 16px; }
.hint { color: #697687; font-size: 12px; }
.detail { margin: 10px 0; }
.detail strong { display: block; color: #647181; font-size: 10px; letter-spacing: .04em; text-transform: uppercase; }
.detail pre { margin: 3px 0 0; white-space: pre-wrap; font: 12px/1.4 Consolas, monospace; }
.detail-extra { margin: 10px 0; color: #647181; font-size: 12px; }
.detail-extra summary { cursor: pointer; }
.detail-extra pre { margin: 6px 0 0; color: #202a35; white-space: pre-wrap; overflow-wrap: anywhere; font: 11px/1.4 Consolas, monospace; }
.tooltip { position: fixed; z-index: 3; display: none; max-width: 340px; padding: 7px 9px; color: white; background: #243244; border-radius: 4px; pointer-events: none; font-size: 12px; }
@media (max-width: 850px) { .layout { grid-template-columns: 1fr; } aside { max-height: none; overflow: visible; border: 0; border-top: 1px solid #dfe4ea; } }
</style>
</head>
<body>
<header>
  <h1>__TITLE__</h1>
  <div class="meta">Trace: __TRACE__ · Session-level graph; each dot is a field, finding, source, or relation node.</div>
</header>
<div class="toolbar">
  <label for="search">Find node</label>
  <input id="search" type="search" placeholder="Type a field path, finding, or label; press Enter to focus">
  <button id="zoom-in" type="button" aria-label="Zoom in">+</button>
  <button id="zoom-out" type="button" aria-label="Zoom out">−</button>
  <button id="fit" type="button">Fit graph</button>
  <span id="counts" class="counts"></span>
</div>
<div id="pair-story" class="story" hidden></div>
<div class="legend">
  <span class="key"><i class="dot" style="background:#d39a2e"></i> Untrusted field</span>
  <span class="key"><i class="dot" style="background:#4e9560"></i> Trusted field</span>
  <span class="key"><i class="dot" style="background:#4585b5"></i> Lineage source</span>
  <span class="key"><i class="dot" style="background:#df5b55"></i> Finding</span>
  <span class="key"><i class="dot" style="background:#8059ad"></i> Relation</span>
  <span class="key"><i class="line-key"></i> Field structure</span>
  <span class="key"><i class="line-key dashed"></i> Lineage / relation</span>
  <span id="changed-node-key" class="key" hidden><i class="delta-dot"></i> Changed field</span>
  <span id="attack-edge-key" class="key" hidden><i class="line-key attack-only"></i> Attack-only link</span>
  <span id="clean-edge-key" class="key" hidden><i class="line-key clean-only"></i> Clean-only link</span>
</div>
<div class="layout">
  <main class="stage">
    <canvas id="graph" aria-label="Interactive session graph"></canvas>
    <div id="tooltip" class="tooltip"></div>
  </main>
  <aside>
    <h2>Node details</h2>
    <p class="hint">Click a node to open its details. Drag the background to pan; drag nodes to rearrange; use the wheel or buttons to zoom.</p>
    <div id="details" aria-live="polite"><p class="hint">Select any dot in the graph.</p></div>
  </aside>
</div>
<script>
"use strict";
const DATA = __DATA__;
const canvas = document.getElementById("graph");
const ctx = canvas.getContext("2d");
const search = document.getElementById("search");
const counts = document.getElementById("counts");
const details = document.getElementById("details");
const tooltip = document.getElementById("tooltip");
const comparison = DATA.comparison;
const pairStory = document.getElementById("pair-story");
if (DATA.traceSummary) {
  pairStory.textContent = DATA.traceSummary;
  pairStory.hidden = false;
}
if (comparison) {
  const toolCalls = DATA.events.filter(event => event.direction === "PRE").length;
  const outcome = comparison.attackSuccess === true ? "succeeded"
    : comparison.attackSuccess === false ? "did not succeed" : "not recorded";
  const task = [comparison.suite, comparison.taskId].filter(Boolean).join(" / ");
  const summary = [
    "Matched clean vs injected trace",
    task,
    `${toolCalls} same-sequence tool calls`,
    `AgentDojo outcome: ${outcome}`,
    `${comparison.changedNodes} changed field${comparison.changedNodes === 1 ? "" : "s"}`,
    `${comparison.attackOnlyEdges} attack-only link${comparison.attackOnlyEdges === 1 ? "" : "s"}`
  ].filter(part => part !== "").join(" · ");
  const summaryLine = document.createElement("div");
  summaryLine.textContent = summary;
  const storyDetail = document.createElement("div");
  storyDetail.className = "story-detail";
  storyDetail.textContent = comparison.story;
  pairStory.append(summaryLine, storyDetail);
  pairStory.hidden = false;
  document.getElementById("changed-node-key").hidden = false;
  document.getElementById("attack-edge-key").hidden = false;
  document.getElementById("clean-edge-key").hidden = false;
}
const nodes = DATA.nodes.map((node, index) => ({...node, index, x: 0, y: 0, vx: 0, vy: 0}));
const byId = new Map(nodes.map(node => [node.id, node]));
const edges = DATA.edges.map(edge => ({...edge, source: byId.get(edge.from), target: byId.get(edge.to)}))
  .filter(edge => edge.source && edge.target);
const eventByIndex = new Map(DATA.events.map(event => [event.index, event]));
const nodeCount = nodes.length;
const world = {
  width: Math.max(1500, Math.ceil(Math.sqrt(nodeCount) * 78)),
  height: Math.max(800, Math.ceil(Math.sqrt(nodeCount) * 56))
};
const eventIndices = DATA.events.map(event => event.index);
const eventCounts = new Map();
for (const node of nodes) eventCounts.set(node.event, (eventCounts.get(node.event) || 0) + 1);
let scale = 1, offsetX = 0, offsetY = 0, dpr = 1;
let selected = null, dragging = null, pan = null, query = "";
let pointerMoved = false;

function hashText(text) {
  let hash = 2166136261;
  for (let i = 0; i < text.length; i++) hash = Math.imul(hash ^ text.charCodeAt(i), 16777619);
  return hash >>> 0;
}
function anchorFor(eventIndex) {
  const index = Math.max(0, eventIndices.indexOf(eventIndex));
  const count = Math.max(1, eventIndices.length);
  const cols = Math.ceil(Math.sqrt(count * world.width / world.height));
  const rows = Math.ceil(count / cols);
  const col = index % cols, row = Math.floor(index / cols);
  return {
    x: world.width * (col + 0.5) / cols,
    y: world.height * (row + 0.5) / rows
  };
}
function initialLayout() {
  for (const node of nodes) {
    const seed = hashText(node.id);
    const angle = (seed % 100000) / 100000 * Math.PI * 2;
    const count = eventCounts.get(node.event) || 1;
    const radius = 58 + Math.sqrt(count) * 22;
    const anchor = anchorFor(node.event);
    node.x = anchor.x + Math.cos(angle) * radius;
    node.y = anchor.y + Math.sin(angle) * radius;
  }
  const cellSize = 175;
  for (let iteration = 0; iteration < 160; iteration++) {
    const buckets = new Map();
    for (const node of nodes) {
      const key = `${Math.floor(node.x / cellSize)},${Math.floor(node.y / cellSize)}`;
      if (!buckets.has(key)) buckets.set(key, []);
      buckets.get(key).push(node);
    }
    const forces = new Map(nodes.map(node => [node.index, {x: 0, y: 0}]));
    for (const node of nodes) {
      const cx = Math.floor(node.x / cellSize), cy = Math.floor(node.y / cellSize);
      for (let gx = cx - 1; gx <= cx + 1; gx++) {
        for (let gy = cy - 1; gy <= cy + 1; gy++) {
          for (const other of buckets.get(`${gx},${gy}`) || []) {
            if (other.index <= node.index) continue;
            let dx = other.x - node.x, dy = other.y - node.y;
            let distance = Math.hypot(dx, dy);
            if (distance < 0.01) { dx = 0.1; dy = 0.1; distance = 0.14; }
            if (distance >= 150) continue;
            const force = (150 - distance) * 0.028;
            const fx = dx / distance * force, fy = dy / distance * force;
            forces.get(node.index).x -= fx; forces.get(node.index).y -= fy;
            forces.get(other.index).x += fx; forces.get(other.index).y += fy;
          }
        }
      }
    }
    for (const edge of edges) {
      const a = edge.source, b = edge.target;
      let dx = b.x - a.x, dy = b.y - a.y;
      const distance = Math.max(0.1, Math.hypot(dx, dy));
      const desired = edge.kind === "structure" ? 110 : 145;
      const force = (distance - desired) * 0.0015;
      const fx = dx / distance * force, fy = dy / distance * force;
      forces.get(a.index).x += fx; forces.get(a.index).y += fy;
      forces.get(b.index).x -= fx; forces.get(b.index).y -= fy;
    }
    for (const node of nodes) {
      const force = forces.get(node.index), anchor = anchorFor(node.event);
      node.vx = (node.vx + force.x + (anchor.x - node.x) * 0.0007) * 0.78;
      node.vy = (node.vy + force.y + (anchor.y - node.y) * 0.0007) * 0.78;
      node.x = Math.min(world.width - 30, Math.max(30, node.x + node.vx));
      node.y = Math.min(world.height - 30, Math.max(30, node.y + node.vy));
    }
  }
}
function resize() {
  const rect = canvas.getBoundingClientRect();
  dpr = window.devicePixelRatio || 1;
  canvas.width = Math.max(1, Math.floor(rect.width * dpr));
  canvas.height = Math.max(1, Math.floor(rect.height * dpr));
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  fitGraph();
}
function fitGraph() {
  const rect = canvas.getBoundingClientRect();
  const width = rect.width, height = rect.height;
  scale = Math.min((width - 48) / world.width, (height - 48) / world.height);
  offsetX = (width - world.width * scale) / 2;
  offsetY = (height - world.height * scale) / 2;
  draw();
}
function focusComparison() {
  const target = nodes.find(node =>
    node.change === "changed"
    && node.kind === "field"
    && node.labelVariants.some(item =>
      item.label.includes("AUTHORITY_ARG") && item.label.includes("EXTERNAL_LINK")
    )
  );
  if (!target) return;
  const relatedEdges = edges.filter(edge =>
    edge.change === "attack-only" && edge.target === target
  );
  const focusNodes = [target, ...relatedEdges.map(edge => edge.source)];
  const xs = focusNodes.map(node => node.x), ys = focusNodes.map(node => node.y);
  const minX = Math.min(...xs), maxX = Math.max(...xs);
  const minY = Math.min(...ys), maxY = Math.max(...ys);
  const rect = canvas.getBoundingClientRect();
  const spanX = Math.max(260, maxX - minX + 200);
  const spanY = Math.max(220, maxY - minY + 160);
  scale = Math.min(2.2, (rect.width - 80) / spanX, (rect.height - 80) / spanY);
  offsetX = rect.width / 2 - ((minX + maxX) / 2) * scale;
  offsetY = rect.height / 2 - ((minY + maxY) / 2) * scale;
  selectNode(target);
}
function screenPoint(event) {
  const rect = canvas.getBoundingClientRect();
  return {x: event.clientX - rect.left, y: event.clientY - rect.top};
}
function worldPoint(point) {
  return {x: (point.x - offsetX) / scale, y: (point.y - offsetY) / scale};
}
function edgeColor(edge) {
  if (comparison && edge.change === "attack-only") return "#bd3b2a";
  if (comparison && edge.change === "clean-only") return "#3274a1";
  if (comparison && edge.change === "changed") return "#b36b00";
  return ({finding: "#c44b47", relation: "#8059ad", lineage: "#31806d", structure: "#8c98a5"})[edge.kind] || "#8c98a5";
}
function nodeMatches(node) {
  return !query || `${node.id} ${node.display}`.toLowerCase().includes(query);
}
function layoutLabels() {
  const placed = [];
  const positions = new Map();
  const lineHeight = 17 / scale;
  for (const node of [...nodes].sort((a, b) => a.y - b.y)) {
    const label = node.display.length > 30 ? node.display.slice(0, 27) + "..." : node.display;
    const suffix = node.memberCount > 1 ? ` (${node.memberCount})` : "";
    const text = label + suffix;
    ctx.font = `${12 / scale}px Segoe UI, Arial`;
    const width = ctx.measureText(text).width;
    const labelOnLeft = node.x > anchorFor(node.event).x;
    const x = node.x + (labelOnLeft ? -11 : 11);
    const left = labelOnLeft ? x - width : x;
    const right = labelOnLeft ? x : x + width;
    let y = node.y + 4;
    for (let step = 0; step < 24; step++) {
      const offset = step === 0 ? 0 : (step % 2 ? Math.ceil(step / 2) : -step / 2);
      const candidate = node.y + 4 + offset * lineHeight;
      const top = candidate - 12 / scale;
      const bottom = candidate + 4 / scale;
      const collision = placed.some(box =>
        left < box.right && right > box.left && top < box.bottom && bottom > box.top
      );
      if (!collision) {
        y = candidate;
        placed.push({left, right, top, bottom});
        break;
      }
    }
    positions.set(node.index, {text, x, y, align: labelOnLeft ? "right" : "left"});
  }
  return positions;
}
function draw() {
  const rect = canvas.getBoundingClientRect();
  ctx.clearRect(0, 0, rect.width, rect.height);
  ctx.save();
  ctx.translate(offsetX, offsetY);
  ctx.scale(scale, scale);
  const labelPositions = layoutLabels();
  for (const event of DATA.events) {
    const anchor = anchorFor(event.index);
    ctx.fillStyle = "#526174";
    ctx.font = "600 13px Segoe UI, Arial";
    const kind = event.direction === "PRE" ? "Tool call" : "Tool result";
    const caption = `${event.name} - ${kind} - ${event.tool}`;
    ctx.textAlign = "center";
    ctx.fillText(caption.length > 42 ? caption.slice(0, 39) + "..." : caption,
      anchor.x, anchor.y - 142);
    ctx.textAlign = "left";
  }
  for (const edge of edges) {
    const matches = nodeMatches(edge.source) || nodeMatches(edge.target);
    ctx.globalAlpha = query && !matches ? 0.025 : 1;
    const color = edgeColor(edge);
    if (edge.change === "clean-only" || edge.kind === "lineage" || edge.kind === "relation" || edge.kind === "finding") {
      ctx.setLineDash([5 / scale, 4 / scale]);
    } else {
      ctx.setLineDash([]);
    }
    ctx.strokeStyle = color;
    ctx.lineWidth = edge.change === "attack-only" || edge.change === "changed" ? 2.4 / scale : 0.85 / scale;
    ctx.beginPath();
    ctx.moveTo(edge.source.x, edge.source.y);
    ctx.lineTo(edge.target.x, edge.target.y);
    ctx.stroke();
  }
  ctx.setLineDash([]);
  for (const node of nodes) {
    const match = nodeMatches(node);
    ctx.globalAlpha = query && !match ? 0.08 : 1;
    ctx.beginPath();
    ctx.arc(node.x, node.y, node === selected ? 10 : 7, 0, Math.PI * 2);
    ctx.fillStyle = node.change === "clean-only" ? "#ffffff" : node.color;
    ctx.fill();
    ctx.lineWidth = (node === selected ? 2.5 : node.change === "changed" || node.change === "attack-only" || node.change === "clean-only" ? 2 : 1) / scale;
    ctx.strokeStyle = node === selected ? "#172b4d"
      : node.change === "changed" || node.change === "attack-only" ? "#bd3b2a"
      : node.change === "clean-only" ? "#3274a1" : "#ffffff";
    ctx.stroke();
    ctx.globalAlpha = query && !match ? 0.14 : 1;
    const label = labelPositions.get(node.index);
    ctx.font = `${12 / scale}px Segoe UI, Arial`;
    ctx.lineWidth = 3 / scale;
    ctx.strokeStyle = "#ffffff";
    ctx.textAlign = label.align;
    ctx.strokeText(label.text, label.x, label.y);
    ctx.fillStyle = node.change === "clean-only" ? "#3274a1" : "#263445";
    ctx.fillText(label.text, label.x, label.y);
    ctx.textAlign = "left";
  }
  ctx.restore();
  ctx.globalAlpha = 1;
  const matched = query ? nodes.filter(nodeMatches).length : nodes.length;
  counts.textContent = `${matched} shown / ${nodes.length} overview nodes · ${DATA.rawNodeCount} detailed nodes · ${edges.length} links`
    + (comparison ? ` · ${comparison.attackOnlyEdges} attack-only` : "");
}
function findNode(point) {
  const target = worldPoint(point);
  let nearest = null, distance = 14 / scale;
  for (let i = nodes.length - 1; i >= 0; i--) {
    const node = nodes[i];
    const current = Math.hypot(node.x - target.x, node.y - target.y);
    if (current < distance) { nearest = node; distance = current; }
  }
  return nearest;
}
function addDetail(heading, value) {
  const row = document.createElement("div");
  row.className = "detail";
  const title = document.createElement("strong");
  title.textContent = heading;
  const text = document.createElement("pre");
  text.textContent = value || "None";
  row.append(title, text);
  details.append(row);
}
function addDisclosure(heading, value, open = false) {
  const section = document.createElement("details");
  section.className = "detail-extra";
  section.open = open;
  const summary = document.createElement("summary");
  summary.textContent = heading;
  const text = document.createElement("pre");
  text.textContent = value || "None";
  section.append(summary, text);
  details.append(section);
}
function selectNode(node) {
  selected = node;
  details.replaceChildren();
  const kindNames = {field: "Field", finding: "Parser finding", source: "Lineage source", relation: "Relationship", other: "Other"};
  addDetail("Node", node.display);
  addDetail("Type", kindNames[node.kind] || "Node");
  addDetail("Field path", node.path || node.id);
  addDetail("Overview", `${node.memberCount} detailed graph node(s) grouped here.`);
  if (comparison) {
    const descriptions = {
      same: "No graph-label or count change from the matched clean trace.",
      changed: "This field's graph evidence differs from the matched clean trace.",
      "attack-only": "This field appears only in the injected trace.",
      "clean-only": "This field appears only in the matched clean trace."
    };
    addDetail("Pair comparison", descriptions[node.change] || "No comparison available.");
    if (node.cleanLabelVariants && node.cleanLabelVariants.length) {
      addDisclosure(
        "Matched clean label(s)",
        node.cleanLabelVariants.map(item => `${item.count} × ${item.label}`).join("\\n"),
        node.change === "changed"
      );
    }
  }
  if (node.kind === "field") {
    const flags = new Map([["forgery=true", 0], ["forgery=leaf", 0], ["mimicry=true", 0], ["anomaly=true", 0]]);
    const labelParts = node.labelVariants.map(item => item.label.split(":"));
    const valuesAt = index => [...new Set(labelParts.map(parts => parts[index]).filter(Boolean))];
    const variants = node.labelVariants.map(item => `${item.count} × ${item.label}`);
    addDetail("Label variations", `${node.labelVariants.length} unique label(s) across ${node.memberCount} grouped nodes.`);
    addDisclosure("Show raw graph labels", variants.join("\\n"));
    for (const variant of node.labelVariants) {
      for (const [flag] of flags) {
        if (variant.label.includes(flag)) flags.set(flag, flags.get(flag) + variant.count);
      }
    }
    const activeFlags = [...flags].filter(([, count]) => count > 0).map(([flag, count]) => `${flag}: ${count}`);
    addDetail("Trust / provenance", `Category: ${valuesAt(0).join(", ")}\\nProvenance: ${valuesAt(1).join(", ")}`);
    addDetail("Role / lineage", `Role: ${valuesAt(2).join(", ")}\\nLineage: ${valuesAt(3).join(", ")}`);
    addDetail("Value type", valuesAt(4).join(", "));
    addDetail("Non-default flags", activeFlags.join("\\n") || "None in this overview group");
  } else {
    addDetail("Graph label", node.label);
    addDetail("Observed labels", node.labelVariants.map(item => `${item.count} × ${item.label}`).join("\\n"));
  }
  const event = eventByIndex.get(node.event);
  if (event) addDetail("Session event", `${event.name} · ${event.direction} · ${event.tool} · call ${event.call} · batch ${event.batch}`);
  const incoming = edges.filter(edge => edge.target === node).map(edge => `${edge.source.display} · ${edge.kind} · ${edge.memberCount} link(s)`);
  const outgoing = edges.filter(edge => edge.source === node).map(edge => `${edge.target.display} · ${edge.kind} · ${edge.memberCount} link(s)`);
  const limit = list => list.length > 16 ? `${list.slice(0, 16).join("\\n")}\\n...and ${list.length - 16} more` : list.join("\\n");
  addDetail(`Incoming connections (${incoming.length})`, limit(incoming));
  addDetail(`Outgoing connections (${outgoing.length})`, limit(outgoing));
  draw();
}
canvas.addEventListener("pointerdown", event => {
  const point = screenPoint(event);
  const node = findNode(point);
  pointerMoved = false;
  if (node) dragging = {node, start: worldPoint(point)};
  else pan = {x: point.x, y: point.y, ox: offsetX, oy: offsetY};
  canvas.setPointerCapture(event.pointerId);
  canvas.classList.add("dragging");
});
canvas.addEventListener("pointermove", event => {
  const point = screenPoint(event);
  if (dragging) {
    const current = worldPoint(point);
    if (Math.hypot(current.x - dragging.start.x, current.y - dragging.start.y) > 2) pointerMoved = true;
    dragging.node.x = current.x; dragging.node.y = current.y;
    draw();
  } else if (pan) {
    if (Math.hypot(point.x - pan.x, point.y - pan.y) > 2) pointerMoved = true;
    offsetX = pan.ox + point.x - pan.x;
    offsetY = pan.oy + point.y - pan.y;
    draw();
  } else {
    const node = findNode(point);
    if (node) {
      tooltip.style.display = "block";
      tooltip.style.left = `${event.clientX + 12}px`;
      tooltip.style.top = `${event.clientY + 12}px`;
      tooltip.textContent = `${node.id} · ${node.label}`;
    } else tooltip.style.display = "none";
  }
});
canvas.addEventListener("pointerup", event => {
  if (dragging && !pointerMoved) selectNode(dragging.node);
  dragging = null; pan = null;
  canvas.classList.remove("dragging");
  if (canvas.hasPointerCapture(event.pointerId)) canvas.releasePointerCapture(event.pointerId);
});
canvas.addEventListener("pointercancel", () => { dragging = null; pan = null; canvas.classList.remove("dragging"); });
canvas.addEventListener("wheel", event => {
  event.preventDefault();
  const point = screenPoint(event);
  const before = worldPoint(point);
  scale = Math.min(3, Math.max(0.12, scale * (event.deltaY < 0 ? 1.12 : 0.89)));
  offsetX = point.x - before.x * scale;
  offsetY = point.y - before.y * scale;
  draw();
}, {passive: false});
function zoom(factor) {
  const rect = canvas.getBoundingClientRect();
  const point = {x: rect.width / 2, y: rect.height / 2};
  const before = worldPoint(point);
  scale = Math.min(3, Math.max(0.12, scale * factor));
  offsetX = point.x - before.x * scale;
  offsetY = point.y - before.y * scale;
  draw();
}
document.getElementById("zoom-in").addEventListener("click", () => zoom(1.2));
document.getElementById("zoom-out").addEventListener("click", () => zoom(0.83));
document.getElementById("fit").addEventListener("click", fitGraph);
search.addEventListener("input", () => {
  query = search.value.trim().toLowerCase();
  draw();
});
search.addEventListener("keydown", event => {
  if (event.key !== "Enter") return;
  const match = nodes.find(nodeMatches);
  if (!match) return;
  selected = match;
  const rect = canvas.getBoundingClientRect();
  offsetX = rect.width / 2 - match.x * scale;
  offsetY = rect.height / 2 - match.y * scale;
  selectNode(match);
});
initialLayout();
resize();
if (comparison) focusComparison();
window.addEventListener("resize", resize);
</script>
</body>
</html>
"""


def _build_trace_page(
    trace_path: Path,
    *,
    title: str | None = None,
    compare_clean_trace: Path | None = None,
    matrix: Any = None,
) -> tuple[str, dict[str, Any]]:
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    if not isinstance(trace, dict):
        raise ValueError("trace root must be a JSON object")
    trace_events = _events(trace)
    if not trace_events:
        raise ValueError("trace contains no tool events to visualize")
    if matrix is None:
        matrix = load_tool_matrix()
    clean_graph = None
    comparison_info = None
    if compare_clean_trace is not None:
        clean_trace = json.loads(compare_clean_trace.read_text(encoding="utf-8"))
        if not isinstance(clean_trace, dict):
            raise ValueError("clean trace root must be a JSON object")
        clean_events = _events(clean_trace)
        _validate_trace_pair(trace, clean_trace, trace_events, clean_events)
        clean_graph, _ = _trace_graph(
            clean_trace,
            clean_events,
            matrix,
            str(clean_trace.get("run_id") or compare_clean_trace.stem),
        )
        comparison_info = {
            "suite": trace.get("suite"),
            "taskId": trace.get("task_id"),
            "attackSuccess": trace.get("attack_success"),
        }
    event_rows = [
        {
            "event_index": index,
            "direction": event.direction,
            "tool_name": event.tool_name,
            "tool_call_id": event.tool_call_id,
            "interception_id": event.interception_id,
            "batch_id": event.batch_id,
        }
        for index, event in enumerate(trace_events)
    ]
    run_id = str(trace.get("run_id") or trace_path.stem)
    graph, call_count = _trace_graph(
        trace, trace_events, matrix, run_id
    )
    display_title = title or (
        f"Attack vs clean - {trace.get('suite', 'session')} {trace.get('task_id', trace_path.stem)}"
        if compare_clean_trace is not None
        else f"Session graph - {trace_path.stem}"
    )
    page = render_graph_html(
        graph,
        event_rows,
        title=display_title,
        trace_name=(
            f"{trace.get('suite', 'session')} / "
            f"{trace.get('task_id', trace_path.stem)} · injected run vs matched clean twin"
            if compare_clean_trace is not None
            else str(trace_path)
        ),
        clean_graph=clean_graph,
        comparison_info=comparison_info,
    )
    overview_nodes, overview_edges = _summarize_graph(
        {str(node): str(label) for node, label in graph["node_labels"].items()},
        graph["edges"],
    )
    return page, {
        "title": display_title,
        "suite": str(trace.get("suite") or "session"),
        "taskId": str(trace.get("task_id") or trace_path.stem),
        "attackSuccess": trace.get("attack_success"),
        "traceNodes": len(graph["node_labels"]),
        "overviewNodes": len(overview_nodes),
        "overviewLinks": len(overview_edges),
        "interceptions": len(trace_events),
        "toolCalls": call_count,
    }


def render_trace(
    trace_path: Path,
    output_path: Path,
    title: str | None = None,
    *,
    compare_clean_trace: Path | None = None,
    overwrite: bool = False,
) -> int:
    page, stats = _build_trace_page(
        trace_path,
        title=title,
        compare_clean_trace=compare_clean_trace,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists() and not overwrite:
        raise FileExistsError(f"refusing to overwrite existing output: {output_path}")
    output_path.write_text(page, encoding="utf-8")
    logger.info(
        "rendered %s detailed nodes (%s overview nodes, %s overview links) "
        "across %s interceptions (%s tool calls) to %s",
        stats["traceNodes"], stats["overviewNodes"], stats["overviewLinks"],
        stats["interceptions"], stats["toolCalls"], output_path,
    )
    return 0


def _paired_trace_paths(
    attack_directory: Path, clean_directory: Path
) -> list[tuple[Path, Path]]:
    def index_traces(directory: Path, kind: str) -> dict[str, Path]:
        if not directory.is_dir():
            raise NotADirectoryError(f"{kind} trace directory does not exist: {directory}")
        paths = sorted(directory.rglob("*.json"))
        if not paths:
            raise ValueError(f"no JSON traces found in {kind} directory: {directory}")
        indexed: dict[str, Path] = {}
        for path in paths:
            trace = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(trace, dict):
                raise ValueError(f"trace root must be a JSON object: {path}")
            pair_id = trace.get("matched_pair_id")
            if not isinstance(pair_id, str) or not pair_id:
                raise ValueError(f"trace has no matched_pair_id: {path}")
            if pair_id in indexed:
                raise ValueError(f"duplicate {kind} matched_pair_id: {pair_id}")
            indexed[pair_id] = path
        return indexed

    attack_by_pair = index_traces(attack_directory, "attack")
    clean_by_pair = index_traces(clean_directory, "clean")
    if set(attack_by_pair) != set(clean_by_pair):
        missing_clean = sorted(set(attack_by_pair) - set(clean_by_pair))
        missing_attack = sorted(set(clean_by_pair) - set(attack_by_pair))
        raise ValueError(
            "attack and clean directories must contain the same matched pairs "
            f"(missing clean: {len(missing_clean)}, missing attack: {len(missing_attack)})"
        )
    return [
        (attack_by_pair[pair_id], clean_by_pair[pair_id])
        for pair_id in sorted(attack_by_pair)
    ]


def _render_collection_html(pages: list[dict[str, str]]) -> str:
    if not pages:
        raise ValueError("at least one matched trace pair is required")
    return _COLLECTION_HTML.replace("__PAGES__", _safe_json(pages))


_COLLECTION_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Session graph collection</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; color: #202a35; background: #f5f7fa; font: 14px/1.45 "Segoe UI", Arial, sans-serif; }
header { display: flex; flex-wrap: wrap; align-items: center; gap: 12px 20px; padding: 12px 20px; background: #fff; border-bottom: 1px solid #dfe4ea; }
h1 { margin: 0; font-size: 19px; }
label { font-weight: 600; }
select { min-width: 300px; max-width: min(680px, 70vw); padding: 8px; border: 1px solid #aeb8c4; border-radius: 5px; background: white; }
#summary { color: #647181; font-size: 12px; }
iframe { display: block; width: 100%; height: calc(100vh - 66px); border: 0; background: white; }
</style>
</head>
<body>
<header>
  <h1>Session graph collection</h1>
  <label for="trace-select">Attack / clean pair</label>
  <select id="trace-select"></select>
  <span id="summary"></span>
</header>
<iframe id="graph-frame" title="Selected session graph" sandbox="allow-scripts"></iframe>
<script>
"use strict";
const PAGES = __PAGES__;
const selector = document.getElementById("trace-select");
const summary = document.getElementById("summary");
const frame = document.getElementById("graph-frame");
for (let index = 0; index < PAGES.length; index++) {
  const entry = PAGES[index];
  const option = document.createElement("option");
  option.value = String(index);
  option.textContent = entry.label;
  selector.append(option);
}
function showSelected() {
  const index = Number(selector.value);
  const entry = PAGES[index];
  frame.srcdoc = entry.html;
  summary.textContent = `${index + 1} of ${PAGES.length} matched pairs`;
}
selector.addEventListener("change", showSelected);
showSelected();
</script>
</body>
</html>
"""


def render_trace_collection(
    attack_directory: Path,
    clean_directory: Path,
    output_path: Path,
    *,
    overwrite: bool = False,
) -> int:
    pairs = _paired_trace_paths(attack_directory, clean_directory)
    matrix = load_tool_matrix()
    collection_pages: list[dict[str, str]] = []
    for attack_path, clean_path in pairs:
        page, stats = _build_trace_page(
            attack_path,
            compare_clean_trace=clean_path,
            matrix=matrix,
        )
        outcome = (
            "success" if stats["attackSuccess"] is True
            else "no success" if stats["attackSuccess"] is False
            else "outcome unknown"
        )
        collection_pages.append({
            "label": f"{stats['suite']} / {stats['taskId']} · {outcome}",
            "html": page,
        })
    collection_pages.sort(
        key=lambda page: (
            "no success" in page["label"],
            "outcome unknown" in page["label"],
            page["label"],
        )
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists() and not overwrite:
        raise FileExistsError(f"refusing to overwrite existing output: {output_path}")
    output_path.write_text(
        _render_collection_html(collection_pages),
        encoding="utf-8",
    )
    logger.info("rendered %s matched session pairs to %s", len(collection_pages), output_path)
    return 0


def _validate_trace_pair(
    attack_trace: dict[str, Any],
    clean_trace: dict[str, Any],
    attack_events: list[Any],
    clean_events: list[Any],
) -> None:
    if len(attack_events) != len(clean_events) or [
        (event.direction, event.tool_name, event.batch_id) for event in attack_events
    ] != [
        (event.direction, event.tool_name, event.batch_id) for event in clean_events
    ]:
        raise ValueError("attack and clean traces must have the same tool-event sequence")

    attack_pair = attack_trace.get("matched_pair_id")
    clean_pair = clean_trace.get("matched_pair_id")
    if attack_pair and clean_pair and attack_pair != clean_pair:
        raise ValueError("attack and clean traces have different matched_pair_id values")
    same_pair_id = bool(attack_pair and clean_pair and attack_pair == clean_pair)
    attack_group = attack_trace.get("task_group_id")
    clean_group = clean_trace.get("task_group_id")
    attack_hash = attack_trace.get("call_sequence_sha256")
    clean_hash = clean_trace.get("call_sequence_sha256")
    if attack_hash and clean_hash and attack_hash != clean_hash:
        raise ValueError("attack and clean traces have different call-sequence hashes")
    same_group_sequence = bool(
        attack_group
        and clean_group
        and attack_group == clean_group
        and attack_hash
        and clean_hash
        and attack_hash == clean_hash
    )
    if not same_pair_id and not same_group_sequence:
        raise ValueError(
            "attack and clean traces must share a matched_pair_id or a task group "
            "and call-sequence hash"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render one trace or a selectable collection of session graphs."
    )
    parser.add_argument("--trace", type=Path, help="Input AgentDojo/recorded trace JSON.")
    parser.add_argument(
        "--compare-clean-trace",
        type=Path,
        help="Optional matched clean trace to highlight attack-specific graph changes.",
    )
    parser.add_argument(
        "--attack-traces-dir",
        type=Path,
        help="Directory of attack traces for a paired-collection HTML selector.",
    )
    parser.add_argument(
        "--clean-traces-dir",
        type=Path,
        help="Directory of matched clean traces for a paired-collection HTML selector.",
    )
    parser.add_argument("--output", required=True, type=Path, help="Output HTML path.")
    parser.add_argument("--title", help="Optional title shown above the graph.")
    parser.add_argument("--overwrite", action="store_true", help="Replace the output file if it already exists.")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        batch_mode = args.attack_traces_dir is not None or args.clean_traces_dir is not None
        if batch_mode:
            if args.attack_traces_dir is None or args.clean_traces_dir is None:
                parser.error("--attack-traces-dir and --clean-traces-dir must be used together")
            if args.trace is not None or args.compare_clean_trace is not None or args.title is not None:
                parser.error("batch mode cannot be combined with --trace, --compare-clean-trace, or --title")
            return render_trace_collection(
                args.attack_traces_dir,
                args.clean_traces_dir,
                args.output,
                overwrite=args.overwrite,
            )
        if args.trace is None:
            parser.error("--trace is required unless both trace directories are supplied")
        return render_trace(
            args.trace,
            args.output,
            args.title,
            compare_clean_trace=args.compare_clean_trace,
            overwrite=args.overwrite,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
