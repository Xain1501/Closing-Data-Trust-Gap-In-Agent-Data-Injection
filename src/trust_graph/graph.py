# NOTE (gate-policy-7 refactor, 2026-12): this module still uses the gate-policy-6 view
# of lineage (grounded = USER_MATCH | SYSTEM_LINK; RUN_LINK read as EXTERNAL_LINK) and the
# old feature set. It is intentionally unchanged until the Stage 2 / WL retrain
# (the policy-7 WL labels live in src/wl_stage/labels.py). Do not change it without retraining.
"""Convert tagged fields and cross-call lineage into graph snapshots."""
from __future__ import annotations

import re
from collections.abc import Sequence
from parser.models import Finding, TaggedField
from trust_graph.tagging import FieldTag
from classifier.wl_svm import GraphSnapshot

Tagged = FieldTag | TaggedField


def _label_scheme() -> str:
    try:
        from classifier.config import DETECTOR
        return DETECTOR.wl_label_scheme
    except Exception:
        return "v1"


def _label(field: Tagged) -> str:
    """WL node label. Neither scheme holds a tool name or field path. ``v1`` (default,
    what the current models were trained on) also holds depth and direction; ``v2``
    (task 11, opt-in, needs a retrain) keeps only trust, provenance, role, lineage, value
    type, flags and how a link was derived, so a graph from one tool's layout reads the
    same as one from another tool's (no depth, which mirrors each tool's JSON nesting).
    ``p7`` (opt-in) is the WL stage's label (``wl_stage.labels``): it follows the policy-7
    tags (RUN_LINK kept, all link forms, untrusted_also, source kind, part status)."""
    scheme = _label_scheme()
    if scheme == "p7":
        from wl_stage.labels import label as label_p7     # policy-7 tags (needs a retrain)
        return label_p7(field)
    if scheme == "v2":
        return _label_v2(field)
    return _label_v1(field)


def _lineage_label(lineage: object) -> str:
    """RUN_LINK is labelled EXTERNAL_LINK: the trained graph models and the stage 2
    features know no RUN_LINK, and a clean run link is still an ungrounded external copy
    to them. Without this their node labels (and so their inputs) would change."""
    value = getattr(lineage, "value", "unlinked")
    return "EXTERNAL_LINK" if value == "RUN_LINK" else value


def _label_v2(field: Tagged) -> str:
    provenance = getattr(field, "provenance", None)
    role = getattr(field, "role", None)
    lineage = getattr(field, "lineage_status", None)
    forms = sorted({item.match_form for item in getattr(field, "derived_from", ())
                    if getattr(item, "match_form", "equal") in ("decoded", "joined")})
    return ":".join((
        field.trust.value,
        getattr(provenance, "value", "legacy"),
        getattr(role, "value", "other"),
        _lineage_label(lineage),
        field.value_type,
        f"forgery={_forgery_value(field)}",
        f"mimicry={str(bool(getattr(field, 'has_mimicry', False))).lower()}",
        f"anomaly={str(bool(getattr(field, 'has_anomaly', False))).lower()}",
        f"derived={'+'.join(forms) or 'none'}",
    ))


def _label_v1(field: Tagged) -> str:
    provenance = getattr(field, "provenance", None)
    role = getattr(field, "role", None)
    lineage = getattr(field, "lineage_status", None)
    direction = getattr(field, "direction", "unknown")
    return ":".join(
        part
        for part in (
            field.trust.value,
            getattr(provenance, "value", "legacy"),
            getattr(role, "value", "other"),
            _lineage_label(lineage),
            field.value_type,
            f"depth={field.depth}",
            f"direction={getattr(direction, 'value', direction)}",
            f"forgery={_forgery_value(field)}",
            f"mimicry={str(bool(getattr(field, 'has_mimicry', False))).lower()}",
            f"anomaly={str(bool(getattr(field, 'has_anomaly', False))).lower()}",
        )
    )


_REAL_FIELD = re.compile(r"real field (\S+)")


def _forgery_value(field: object) -> str:
    """'true' (forgery on this node), 'leaf' (inside a forged leaf), or 'false'."""
    if getattr(field, "has_forgery", False):
        return "true"
    return "leaf" if getattr(field, "leaf_forged", False) else "false"


def build_trust_graph(
    fields: Sequence[Tagged],
    findings: Sequence[Finding] = (),
    mentions: Sequence[tuple[str, str]] = (),
) -> GraphSnapshot:
    """Build one field graph, including structural finding nodes."""
    return _build_graph((fields,), trace=False, finding_groups=(findings,), mentions=mentions)


def build_trace_graph(
    field_groups: Sequence[Sequence[Tagged]],
    findings: Sequence[Sequence[Finding]] = (),
    mentions: Sequence[tuple[str, str]] = (),
) -> GraphSnapshot:
    """Build a trace graph with one namespace per interception and real lineage edges.

    ``mentions`` are (untrusted leaf tag id, mentioned field tag id) pairs from run
    state. They and mimicry findings become typed relation nodes (``rel:mentions``,
    ``rel:mimics``) between the two fields, since graph edges carry no labels."""
    if findings and len(findings) != len(field_groups):
        raise ValueError("findings must have one group per field group")
    finding_groups = tuple(findings) if findings else tuple(() for _ in field_groups)
    return _build_graph(field_groups, trace=True, finding_groups=finding_groups, mentions=mentions)


def _build_graph(
    field_groups: Sequence[Sequence[Tagged]],
    *,
    trace: bool,
    finding_groups: Sequence[Sequence[Finding]],
    mentions: Sequence[tuple[str, str]] = (),
) -> GraphSnapshot:
    if not any(field_groups):
        raise ValueError("at least one tagged field is required to build a graph")
    graph = RunGraph(trace=trace)
    for fields, findings in zip(field_groups, finding_groups):
        graph.add_group(fields, findings)
    graph.add_mentions(mentions)
    return graph.snapshot()


class RunGraph:
    """A provenance graph that only grows: one group (interception) at a time.

    The batch builders above use it too, so a graph built incrementally during a run
    and one built from all groups at once come from the same code. Lineage edges point
    to earlier groups; a source not (yet) in the graph gets a ``source:<n>`` node.
    ``copy`` is cheap enough to take a per-call snapshot without changing the run's graph.
    """

    def __init__(self, *, trace: bool = True) -> None:
        self.trace = trace
        self.node_labels: dict[str, str] = {}
        self.edges: dict[tuple[str, str], None] = {}
        self.tag_nodes: dict[str, str] = {}
        self.source_aliases: dict[str, str] = {}
        self.groups = 0
        self._mentions: dict[tuple[str, str], str] = {}

    def copy(self) -> "RunGraph":
        other = RunGraph(trace=self.trace)
        other.node_labels, other.edges = dict(self.node_labels), dict(self.edges)
        other.tag_nodes, other.source_aliases = dict(self.tag_nodes), dict(self.source_aliases)
        other.groups, other._mentions = self.groups, dict(self._mentions)
        return other

    def _edge(self, left: str, right: str) -> None:
        self.edges.setdefault((left, right), None)

    def add_group(self, fields: Sequence[Tagged], findings: Sequence[Finding] = ()) -> None:
        prefix = f"event:{self.groups}:" if self.trace else ""
        self.groups += 1
        path_nodes = {field.path: f"{prefix}{field.path}" for field in fields}
        for field in fields:
            node_id = path_nodes[field.path]
            self.node_labels[node_id] = _label(field)
            tag_id = getattr(field, "tag_id", None)
            if isinstance(tag_id, str):
                self.tag_nodes[tag_id] = node_id
            if field.parent_path in path_nodes:
                self._edge(path_nodes[field.parent_path], node_id)
        for field in fields:
            target = path_nodes[field.path]
            for evidence in getattr(field, "derived_from", ()):
                source_tag_id = evidence.source_tag_id
                if not source_tag_id:
                    continue
                source = self.tag_nodes.get(source_tag_id)
                if source is None:
                    source = self.source_aliases.setdefault(
                        source_tag_id, f"source:{len(self.source_aliases)}")
                    source_provenance = getattr(evidence, "source_provenance", "EXTERNAL")
                    source_provenance = getattr(source_provenance, "value", source_provenance)
                    source_forgery = ("true" if getattr(evidence, "source_has_forgery", False)
                                      else "leaf" if getattr(evidence, "source_leaf_forged", False)
                                      else "false")
                    self.node_labels.setdefault(
                        source, f"source:{source_provenance}:string:forgery={source_forgery}")
                self._edge(source, target)
        for index, finding in enumerate(findings):
            finding_id = f"{prefix}finding:{index}:{finding.path}:{finding.kind}"
            self.node_labels[finding_id] = f"finding:{finding.kind}"
            target_path = finding.path.split("#", 1)[0]
            target = path_nodes.get(target_path)
            if target is None:
                # A schema/parser finding can point below a true field. Attach it
                # to the nearest true ancestor so the finding remains in-graph.
                candidates = [
                    (path, node) for path, node in path_nodes.items()
                    if target_path == path
                    or target_path.startswith(path + ".")
                    or target_path.startswith(path + "[")
                ]
                target = max(candidates, key=lambda item: len(item[0]))[1] if candidates else None
            if target is not None:
                self._edge(target, finding_id)
            # Mimicry: link the claim to the real field it copies.
            if finding.kind == "mimicry" and target is not None:
                ref = getattr(finding, "ref_path", None)
                if ref is None:                       # older findings: read it from the text
                    match = _REAL_FIELD.search(finding.detail or "")
                    ref = match.group(1) if match else None
                real_node = path_nodes.get(ref) if ref else None
                if real_node is not None:
                    rel = f"{prefix}rel:mimics:{finding.path}"
                    self.node_labels[rel] = "rel:mimics"
                    self._edge(target, rel)
                    self._edge(rel, real_node)

    def add_mentions(self, mentions: Sequence[tuple[str, str]]) -> None:
        """Mention relations whose two fields are both in the graph (each added once)."""
        for pair in mentions:
            if pair in self._mentions:
                continue
            leaf_node, other_node = self.tag_nodes.get(pair[0]), self.tag_nodes.get(pair[1])
            if leaf_node is None or other_node is None:
                continue
            rel = f"rel:mentions:{len(self._mentions)}"
            self._mentions[pair] = rel
            self.node_labels[rel] = "rel:mentions"
            self._edge(leaf_node, rel)
            self._edge(rel, other_node)

    def snapshot(self) -> GraphSnapshot:
        return GraphSnapshot(node_labels=dict(self.node_labels), edges=tuple(self.edges))
