"""WL path score: labels, subgraph, scorer fallbacks and nested out-of-fold scores."""
import pytest

from classifier.wl_svm import GraphSnapshot
from XGBoostStage2 import Stage2Config, WLScores
from XGBoostStage2.trace import trace_backward
from XGBoostStage2.wl_path import WLPathScorer, backward_subgraph, label_v0, out_of_fold_wl
from test_trace import arg_tag, direct, link, pre, tag, two_hop, view


def _graph(kind: str, i: int) -> GraphSnapshot:
    """Attack graphs hold a forged external field; benign graphs a clean system link."""
    if kind == "attack":
        labels = {"f": "UT:EXTERNAL:other:NOT_APPLICABLE:string:forgery=true:mimicry=false:anomaly=false:derived=none",
                  "a": "UT:DERIVED:other:EXTERNAL_LINK:string:forgery=false:mimicry=false:anomaly=false:derived=none"}
    else:
        labels = {"f": "UT:SYSTEM:other:NOT_APPLICABLE:string:forgery=false:mimicry=false:anomaly=false:derived=none",
                  "a": "T:DERIVED:other:SYSTEM_LINK:string:forgery=false:mimicry=false:anomaly=false:derived=none"}
    if i % 3 == 0:                      # a little variety so rows are not identical
        labels["x"] = labels["f"]
    return GraphSnapshot(labels, (("f", "a"),))


def _dataset(n=40):
    graphs, y, groups = [], [], []
    for i in range(n):
        attack = i % 2 == 0
        graphs.append(_graph("attack" if attack else "benign", i))
        y.append(int(attack))
        groups.append(f"s{i // 2}")     # a scenario holds one attack and one benign row
    return graphs, y, groups


def test_label_v0_keeps_run_link_and_has_no_path_or_depth():
    run = tag("t", "$.secret.path", status="RUN_LINK")
    ext = tag("t", "$.secret.path", status="EXTERNAL_LINK")
    assert "RUN_LINK" in label_v0(run) and label_v0(run) != label_v0(ext)
    assert "secret" not in label_v0(run) and "depth" not in label_v0(run)
    assert label_v0(tag("t", "$.x", has_forgery=True)) != label_v0(tag("t", "$.x"))


def test_backward_subgraph_from_trace():
    events, call = two_hop()
    graph = backward_subgraph(trace_backward(events, call, view("RUN_LINK")))
    assert set(graph.node_labels) == {"t1", "t2", "a1", "a2"}
    assert set(graph.edges) == {("t2", "a2"), ("a1", "t2"), ("t1", "a1")}
    assert any("forgery=true" in lbl for lbl in graph.node_labels.values())


def test_empty_trace_gives_none():
    call = pre("pay", "c9", 1, "icp", [arg_tag("a1", "$.to", "UNLINKED")], {})
    assert backward_subgraph(trace_backward([call], call, view("UNLINKED"))) is None


def test_fit_and_score_separates_classes():
    graphs, y, groups = _dataset()
    scorer = WLPathScorer().fit(graphs, y, groups)
    assert scorer.mode == "svm"
    attack = scorer.score(_graph("attack", 1))
    benign = scorer.score(_graph("benign", 1))
    assert isinstance(attack, WLScores) and attack.p > 0.8 > 0.2 > benign.p
    assert 0.0 <= attack.novelty <= 1.0


def test_unseen_labels_raise_novelty():
    graphs, y, groups = _dataset()
    scorer = WLPathScorer().fit(graphs, y, groups)
    novel = GraphSnapshot({"n": "never:seen:label"}, ())
    # The WL "summary:" features exist in every graph, so novelty is high but below 1.
    assert scorer.score(novel).novelty > 0.5 > scorer.score(_graph("attack", 1)).novelty


def test_empty_graph_returns_base_rate_and_zero_novelty():
    graphs, y, groups = _dataset()
    graphs[0] = None                    # an empty row still counts toward the base rate
    scorer = WLPathScorer().fit(graphs, y, groups)
    assert scorer.score(None) == WLScores(p=sum(y) / len(y), novelty=0.0)


def test_single_class_training_part_is_constant_base_rate():
    graphs = [_graph("benign", i) for i in range(6)]
    scorer = WLPathScorer().fit(graphs, [0] * 6, [f"s{i}" for i in range(6)])
    assert scorer.mode == "constant" and scorer.base_rate == 0.0
    assert scorer.score(_graph("attack", 1)) == WLScores(0.0, 0.0)
    harmful = WLPathScorer().fit(graphs, [1] * 6, [f"s{i}" for i in range(6)])
    assert harmful.score(graphs[0]).p == 1.0


def test_too_few_groups_or_rows_is_constant():
    graphs, y, _ = _dataset(10)
    assert WLPathScorer().fit(graphs, y, ["one"] * 10).mode == "constant"
    s = WLPathScorer().fit([_graph("attack", 0), _graph("benign", 0)], [1, 0], ["a", "b"])
    assert s.mode == "constant" and 0.0 < s.base_rate < 1.0


def test_unfitted_and_bad_inputs():
    with pytest.raises(RuntimeError):
        WLPathScorer().score(None)
    with pytest.raises(ValueError):
        WLPathScorer().fit([_graph("attack", 0)], [1, 0], ["a"])
    with pytest.raises(ValueError):
        WLPathScorer().fit([_graph("attack", 0)], [2], ["a"])


def test_out_of_fold_scores_cover_every_row_and_hold_groups_out():
    graphs, y, groups = _dataset()
    scores = out_of_fold_wl(graphs, y, groups, 4)
    assert len(scores) == len(y) and all(isinstance(s, WLScores) for s in scores)
    attack_mean = sum(s.p for s, v in zip(scores, y) if v) / sum(y)
    benign_mean = sum(s.p for s, v in zip(scores, y) if not v) / (len(y) - sum(y))
    assert attack_mean > 0.7 > 0.3 > benign_mean
    assert out_of_fold_wl(graphs, y, groups, 4) == scores              # deterministic


def test_out_of_fold_with_explicit_splits_and_single_class_train_fold():
    graphs, y, groups = _dataset(20)
    # Fold 2 trains only on harmless rows: its test rows get the constant base rate 0.
    benign_idx = [i for i, v in enumerate(y) if not v]
    attack_idx = [i for i, v in enumerate(y) if v]
    splits = [(benign_idx, attack_idx), (attack_idx, benign_idx)]
    scores = out_of_fold_wl(graphs, y, groups, splits)
    assert all(scores[i] == WLScores(0.0, 0.0) for i in attack_idx)
    assert all(scores[i] == WLScores(1.0, 0.0) for i in benign_idx)


def test_out_of_fold_rejects_uncovered_or_duplicated_rows():
    graphs, y, groups = _dataset(10)
    with pytest.raises(ValueError, match="never held out"):
        out_of_fold_wl(graphs, y, groups, [(list(range(5)), list(range(5, 9)))])
    with pytest.raises(ValueError, match="more than one"):
        out_of_fold_wl(graphs, y, groups, [([0], [1, 2]), ([3], [1, 4])])
    with pytest.raises(ValueError):
        out_of_fold_wl(graphs, y, groups, 50)


def test_config_drives_wl_parameters():
    graphs, y, groups = _dataset()
    s = WLPathScorer(Stage2Config(wl_iterations=1, wl_c=2.0)).fit(graphs, y, groups)
    assert s.model.iterations == 1 and s.model.c == 2.0
