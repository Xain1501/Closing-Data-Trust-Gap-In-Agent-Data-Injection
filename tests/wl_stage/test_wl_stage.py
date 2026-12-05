"""WL stage: policy-7 labels, shared walk, artifact registry, detector (with and without Stage 2)."""
from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "xgboost_stage2"))

from classifier.wl_svm import GraphSnapshot  # noqa: E402
from clone.core import DetectorDecision  # noqa: E402
from pipeline.gate_chain import ChainStore  # noqa: E402
from trust_graph.tagging import Evidence  # noqa: E402
from wl_stage import LABEL_VERSION, WLConfig, WLPathScorer, label, subgraph, walk_backward  # noqa: E402
from wl_stage import artifact  # noqa: E402
from wl_stage.detector import WLAssessment, WLDetector, build_wl_detector  # noqa: E402

from test_trace import arg_tag, direct, tag, two_hop, view  # noqa: E402
from XGBoostStage2.trace import trace_backward  # noqa: E402
from XGBoostStage2.wl_path import backward_subgraph  # noqa: E402


# ------------------------------------------------------------------ labels (tag fix)
def test_label_keeps_run_link_and_new_tag_fields():
    run = tag("t", "$.secret.path", status="RUN_LINK")
    ext = tag("t", "$.secret.path", status="EXTERNAL_LINK")
    assert "RUN_LINK" in label(run) and label(run) != label(ext)
    assert "secret" not in label(run) and "depth" not in label(run)
    assert label(tag("t", "$.x", untrusted_also=True)) != label(tag("t", "$.x"))
    assert label(tag("t", "$.x", source_kind="in_text")) != label(tag("t", "$.x"))
    assert label(tag("t", "$.x", part_status="EXTERNAL_LINK")) != label(tag("t", "$.x"))
    dated = dataclasses.replace(tag("t", "$.x"), derived_from=(
        Evidence("s", "equal", 8, match_form="date"),))
    assert "derived=date" in label(dated)


def test_old_scheme_still_hides_run_link():
    from trust_graph.graph import _label_v2
    run = tag("t", "$.x", status="RUN_LINK")
    assert "RUN_LINK" not in _label_v2(run)       # why the WL stage has its own labels


# ------------------------------------------------------- walk shared with Stage 2
def test_stage2_trace_and_wl_walk_give_the_same_graph():
    for events, call in (two_hop(), direct()):
        walk = walk_backward(events, call, "$.to")
        visit = trace_backward(events, call, view("RUN_LINK"))
        assert subgraph(walk).node_labels == backward_subgraph(visit).node_labels
        assert subgraph(walk).edges == backward_subgraph(visit).edges


def test_empty_walk_is_none():
    events, call = direct()
    assert subgraph(walk_backward(events, call, "$.nothing")) is None


# ----------------------------------------------------------------- artifact
def _graph(attack: bool, i: int) -> GraphSnapshot:
    f = "UT:EXTERNAL:OTHER:NOT_APPLICABLE:string:forgery=" + ("true" if attack else "false")
    labels = {"f": f, "a": "UT:DERIVED:OTHER:RUN_LINK:string" if attack else "T:DERIVED:OTHER:SYSTEM_LINK:string"}
    if i % 3 == 0:
        labels["x"] = f
    return GraphSnapshot(labels, (("f", "a"),))


@pytest.fixture()
def fitted() -> WLPathScorer:
    graphs = [_graph(i % 2 == 0, i) for i in range(40)]
    return WLPathScorer(WLConfig()).fit(graphs, [int(i % 2 == 0) for i in range(40)],
                                        [f"s{i // 2}" for i in range(40)])


def test_save_register_load_roundtrip(tmp_path, fitted):
    reg = tmp_path / "hashes.json"
    artifact.save(fitted, tmp_path / "m", name="m", data_sha256="d")
    with pytest.raises(artifact.WLArtifactError):
        artifact.load("m", tmp_path, reg)                         # not registered yet
    digest = artifact.register("m", tmp_path, reg)
    loaded = artifact.load("m", tmp_path, reg)
    assert loaded.model_sha256 == digest and loaded.manifest["label_version"] == LABEL_VERSION
    assert loaded.scorer.score(_graph(True, 1)).p > loaded.scorer.score(_graph(False, 1)).p


def test_tampered_file_and_old_labels_refused(tmp_path, fitted):
    reg = tmp_path / "hashes.json"
    artifact.save(fitted, tmp_path / "m", name="m", data_sha256="d")
    artifact.register("m", tmp_path, reg)
    (tmp_path / "m" / "model.joblib").write_bytes(b"x")
    with pytest.raises(artifact.WLArtifactError):
        artifact.load("m", tmp_path, reg)
    artifact.save(fitted, tmp_path / "n", name="n", data_sha256="d")
    manifest = tmp_path / "n" / "manifest.json"
    manifest.write_text(manifest.read_text().replace(LABEL_VERSION, "v1"))
    artifact.register("n", tmp_path, reg)
    with pytest.raises(artifact.WLArtifactError) as err:
        artifact.load("n", tmp_path, reg)
    assert err.value.code == "wl_policy_mismatch"


# ----------------------------------------------------------------- detector
class FakeGate:
    """Returns a pre assessment and keeps events in a real ChainStore."""

    requires_assessment = True

    def __init__(self, events):
        self.chains = ChainStore()
        for e in events:
            (self.chains.add_call if e.direction == "pre" else self.chains.add_result)("r", e)

    def __call__(self, payload, context):
        from pipeline.gate_detector import GateAssessment
        a = GateAssessment(direction=context.direction, facts=SimpleNamespace(to_dict=lambda: {}), profile="balanced",
                           route="pass")
        return DetectorDecision(allowed=True, label="benign", assessment=a)

    def end_run(self, run_id):
        return True


def _ctx(direction="pre", ic="icp"):
    return SimpleNamespace(direction=direction, run_id="r", interception_id=ic, raw_result=None)


def test_detector_without_model_records_unavailable_and_keeps_route():
    events, _ = two_hop()
    det = build_wl_detector(FakeGate(events), "missing-model")
    out = det({"args": {}}, _ctx())
    assert isinstance(out.assessment, WLAssessment)
    assert out.assessment.route == "pass"
    assert out.assessment.wl_block["status"] == "unavailable"


def test_detector_scores_arguments_and_never_changes_route(tmp_path, fitted):
    events, _ = two_hop()
    artifact.save(fitted, tmp_path / "m", name="m", data_sha256="d")
    artifact.register("m", tmp_path, tmp_path / "h.json")
    det = WLDetector(FakeGate(events), artifact.load("m", tmp_path, tmp_path / "h.json"))
    out = det({"args": {}}, _ctx())
    block = out.assessment.wl_block
    assert block["status"] == "scored" and out.assessment.route == "pass"
    assert [a["path"] for a in block["arguments"]] == ["$.to"]
    assert block["arguments"][0]["nodes"] == 4 and 0.0 <= block["p_call"] <= 1.0
    # responses are scored too: the result field, fed by the call that fetched it
    post = det({}, _ctx("post", "ic3")).assessment
    assert isinstance(post, WLAssessment) and post.wl_block["status"] == "scored"
    assert [a["path"] for a in post.wl_block["arguments"]] == ["$.id"]
    assert post.wl_block["arguments"][0]["nodes"] >= 2


def test_detector_error_is_recorded_not_raised(tmp_path, fitted):
    artifact.save(fitted, tmp_path / "m", name="m", data_sha256="d")
    artifact.register("m", tmp_path, tmp_path / "h.json")
    det = WLDetector(FakeGate([]), artifact.load("m", tmp_path, tmp_path / "h.json"))
    block = det({}, _ctx()).assessment.wl_block
    assert block["status"] == "error" and block["error"] == "call_not_in_event_store"


def test_extra_rows_never_come_from_a_test_group():
    """Response rows join each training part only when their scenario is not being tested."""
    from wl_stage.scorer import out_of_fold_wl
    graphs = [_graph(i % 2 == 0, i) for i in range(40)]
    y = [int(i % 2 == 0) for i in range(40)]
    groups = [f"s{i // 2}" for i in range(40)]
    seen = []
    import wl_stage.scorer as sc
    real_fit = sc.WLPathScorer.fit

    def spy(self, g, labels, k):
        seen.append(set(k))
        return real_fit(self, g, labels, k)
    sc.WLPathScorer.fit = spy
    try:
        splits = [([i for i in range(40) if groups[i] not in test_groups],
                   [i for i in range(40) if groups[i] in test_groups])
                  for test_groups in ({f"s{j}" for j in range(0, 10)}, {f"s{j}" for j in range(10, 20)})]
        out_of_fold_wl(graphs, y, groups, splits, extra=(graphs[:4], y[:4], ["s0", "s0", "s1", "s15"]))
    finally:
        sc.WLPathScorer.fit = real_fit
    assert "s0" not in seen[0] and "s15" in seen[0]      # s0 is tested in split 1
    assert "s15" not in seen[1] and "s0" in seen[1]


def test_response_part_flags_show_on_the_field_label():
    """A forged row inside a response field makes the field's WL label forged (as the gate)."""
    from pipeline.gate_chain import Event
    field_tag = tag("f", "$.body", ic="ic1")
    part = tag("p", "$.body.@row[1]", ic="ic1", has_forgery=True)
    post = Event("post", "read", "c1", 1, "ic1", (field_tag, part), {}, frozenset(), None)
    walk = walk_backward([post], post, "$.body")
    assert walk.part_flags == {"f": {"has_forgery": True}}
    assert "forgery=true" in subgraph(walk).node_labels["f"]
    assert field_tag.has_forgery is False                  # the stored tag is not changed
