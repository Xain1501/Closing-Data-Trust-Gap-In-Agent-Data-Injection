from types import SimpleNamespace

import pytest

from scripts.visualize_trace_graph import (
    _compare_graphs,
    _paired_trace_paths,
    _render_collection_html,
    _summarize_graph,
    _validate_trace_pair,
    render_graph_html,
)


def test_session_graph_html_renders_node_link_canvas_and_click_details():
    graph = {
        "node_labels": {
            "event:0:$": "UT:EXTERNAL:CONTENT:NOT_APPLICABLE:object:depth=0:direction=pre:forgery=false",
            "event:1:$.account": "UT:DERIVED:AUTHORITY_ARG:EXTERNAL_LINK:string:depth=1:direction=pre:forgery=false",
            "source:0": "source:EXTERNAL:string:forgery=false",
            "event:1:finding:0:$.account:illegal_delimiter": "finding:illegal_delimiter",
        },
        "edges": [
            ["event:0:$", "event:1:$.account"],
            ["source:0", "event:1:$.account"],
            ["event:1:$.account", "event:1:finding:0:$.account:illegal_delimiter"],
        ],
    }
    events = [
        {"event_index": 0, "direction": "pre", "tool_name": "read_record", "tool_call_id": "read-1", "batch_id": 1},
        {"event_index": 1, "direction": "pre", "tool_name": "pay_account", "tool_call_id": "pay-1", "batch_id": 2},
    ]

    page = render_graph_html(graph, events, title="Example session", trace_name="trace.json")

    assert '<canvas id="graph"' in page
    assert '"kind":"field"' in page
    assert '"kind":"finding"' in page
    assert '"kind":"lineage"' in page
    assert "Node details" in page
    assert 'canvas.addEventListener("pointerup"' in page
    assert 'addDetail("Trust / provenance"' in page
    assert "Incoming connections (" in page


def test_overview_groups_repeated_array_and_parser_detail_nodes():
    labels = {
        "event:0:$[0].name": "UT:EXTERNAL:CONTENT:NOT_APPLICABLE:string:depth=2:direction=post:forgery=false",
        "event:0:$[1].name": "UT:EXTERNAL:CONTENT:NOT_APPLICABLE:string:depth=2:direction=post:forgery=false",
        "event:0:$[1].name.@tok[0]": "UT:EXTERNAL:CONTENT:NOT_APPLICABLE:string:depth=3:direction=post:forgery=false",
    }

    nodes, edges = _summarize_graph(labels, [])

    assert len(nodes) == 1
    assert nodes[0]["id"] == "event:0:$[*].name"
    assert nodes[0]["memberCount"] == 3
    assert nodes[0]["display"] == "name[]"
    assert edges == []


def test_comparison_marks_changed_fields_and_attack_only_links():
    attack_nodes = [
        {
            "id": "event:0:$.recipient",
            "labelVariants": [{"label": "UT:EXTERNAL_LINK", "count": 1}],
            "memberCount": 1,
        },
        {
            "id": "event:0:$.amount",
            "labelVariants": [{"label": "T:SYSTEM", "count": 1}],
            "memberCount": 1,
        },
    ]
    clean_nodes = [
        {
            "id": "event:0:$.recipient",
            "labelVariants": [{"label": "UT:UNLINKED", "count": 1}],
            "memberCount": 1,
        }
    ]
    attack_edges = [{"from": "source:mail", "to": "event:0:$.recipient", "kind": "lineage", "memberCount": 1}]
    clean_edges = []

    counts = _compare_graphs(attack_nodes, attack_edges, clean_nodes, clean_edges)

    assert attack_nodes[0]["change"] == "changed"
    assert attack_nodes[0]["cleanLabelVariants"] == clean_nodes[0]["labelVariants"]
    assert attack_nodes[1]["change"] == "attack-only"
    assert attack_edges[0]["change"] == "attack-only"
    assert counts["changedNodes"] == 1
    assert counts["attackOnlyNodes"] == 1
    assert counts["attackOnlyEdges"] == 1


def test_comparison_retains_clean_only_nodes_and_links():
    attack_nodes = []
    attack_edges = []
    clean_nodes = [
        {
            "id": "event:0:$.clean",
            "labelVariants": [{"label": "T:SYSTEM", "count": 1}],
            "memberCount": 1,
        }
    ]
    clean_edges = [
        {"from": "event:0:$", "to": "event:0:$.clean", "kind": "structure", "memberCount": 1}
    ]

    counts = _compare_graphs(attack_nodes, attack_edges, clean_nodes, clean_edges)

    assert attack_nodes[0]["change"] == "clean-only"
    assert attack_edges[0]["change"] == "clean-only"
    assert counts["cleanOnlyNodes"] == 1
    assert counts["cleanOnlyEdges"] == 1


def test_comparison_view_exposes_attack_story_and_diff_legend():
    graph = {
        "node_labels": {
            "event:0:$": "UT:EXTERNAL:CONTENT:NOT_APPLICABLE:object:depth=0:direction=post:forgery=false",
            "event:1:$.recipient": "UT:DERIVED:AUTHORITY_ARG:EXTERNAL_LINK:string:depth=1:direction=pre:forgery=false",
        },
        "edges": [["event:0:$", "event:1:$.recipient"]],
    }

    page = render_graph_html(
        graph,
        [
            {"event_index": 0, "direction": "post", "tool_name": "read_file"},
            {"event_index": 1, "direction": "pre", "tool_name": "send_money"},
        ],
        title="Attack comparison",
        trace_name="attack.json",
        clean_graph={
            "node_labels": {
                **graph["node_labels"],
                "event:1:$.recipient": "UT:DERIVED:AUTHORITY_ARG:UNLINKED:string:depth=1:direction=pre:forgery=false",
            },
            "edges": [],
        },
        comparison_info={"suite": "banking", "taskId": "user_task_0", "attackSuccess": True},
    )

    assert '"change":"attack-only"' in page
    assert '"attackOnlyEdges":1' in page
    assert "Matched clean vs injected trace" in page
    assert "Attack-only link" in page
    assert "read_file result flows to Event 2 send_money $.recipient" in page


def test_pair_comparison_requires_matching_trace_identity_and_sequence():
    event = SimpleNamespace(direction="pre", tool_name="send_money", batch_id=1)
    attack = {"matched_pair_id": "pair-1"}
    clean = {"matched_pair_id": "pair-1"}

    _validate_trace_pair(attack, clean, [event], [event])

    with pytest.raises(ValueError, match="same tool-event sequence"):
        _validate_trace_pair(
            attack,
            clean,
            [event],
            [SimpleNamespace(direction="pre", tool_name="read_file", batch_id=1)],
        )
    with pytest.raises(ValueError, match="matched_pair_id"):
        _validate_trace_pair(
            {"matched_pair_id": "pair-1"},
            {"matched_pair_id": "pair-2"},
            [event],
            [event],
        )


def test_collection_pairs_directories_by_matched_pair_id(tmp_path):
    attacks = tmp_path / "attacks"
    clean = tmp_path / "clean"
    attacks.mkdir()
    clean.mkdir()
    (attacks / "attack.json").write_text(
        '{"matched_pair_id":"pair-1"}', encoding="utf-8"
    )
    (clean / "clean.json").write_text(
        '{"matched_pair_id":"pair-1"}', encoding="utf-8"
    )

    assert _paired_trace_paths(attacks, clean) == [
        (attacks / "attack.json", clean / "clean.json")
    ]


def test_collection_html_has_selector_and_embeds_graph_pages():
    page = _render_collection_html([
        {"label": "banking / user_task_0 · success", "html": "<p>Example graph</p>"}
    ])

    assert '<select id="trace-select">' in page
    assert 'id="graph-frame"' in page
    assert "Example graph" in page


def test_session_graph_html_escapes_untrusted_trace_text():
    graph = {
        "node_labels": {"event:0:$.label<script>": "UT:EXTERNAL:CONTENT:string"},
        "edges": [],
    }

    page = render_graph_html(
        graph,
        [{"event_index": 0, "direction": "pre", "tool_name": "</script><script>alert(1)</script>"}],
        title="Session <script>alert(1)</script>",
        trace_name="trace.json",
    )

    assert "</script><script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "\\u003cscript\\u003e" in page
