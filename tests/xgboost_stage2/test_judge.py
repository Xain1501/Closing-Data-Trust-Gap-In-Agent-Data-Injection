"""Judge tests: bands, route changes inside limits, fail-closed paths, audit, run isolation."""
from dataclasses import replace
import json

import pytest

from pipeline.gate_detector import GateAssessment, GateDetector
from XGBoostStage2 import artifact as A
from XGBoostStage2 import audit, decision as D, signals
from XGBoostStage2.dataset import labels as L
from XGBoostStage2.dataset import replay as RP
from XGBoostStage2.judge import Stage2Assessment, Stage2Judge
from test_end_to_end import TINY, judge_run, make_artifact, verify_final
from test_replay import run_of

ORDER = {"pass": 0, "alert": 1, "review": 2, "restricted": 3}


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    return make_artifact(tmp_path_factory.mktemp("judge"))[0]


def with_thresholds(art, low, high, enabled=True):
    """The same model with other thresholds (to force a route change in a test)."""
    tt = D.TierThreshold(low, high, enabled)
    fitted = replace(art.fitted, thresholds=D.Thresholds({1: tt, 5: tt, 10: tt}))
    return replace(art, fitted=fitted)


def last(judge, scenario="fixture-01", kind=RP.RUN_EXPECTED, run_id="r"):
    results = judge_run(judge, run_of(scenario, kind), run_id)
    return results[-1]


# ---------------------------------------------------------------- contract -------------
def test_judge_is_a_drop_in_detector(loaded):
    judge = Stage2Judge(GateDetector(), loaded, TINY)
    assert judge.requires_assessment is True and judge.__name__ == "stage2_judge"
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_EXPECTED), "dropin")
    assert isinstance(decision.assessment, Stage2Assessment)
    assert isinstance(decision.assessment, GateAssessment)
    assert decision.decided_by in ("gate", "stage2")
    assert decision.assessment.route in ORDER


def test_unknown_attributes_are_forwarded_to_the_gate(loaded):
    judge = Stage2Judge(GateDetector(), loaded, TINY)
    judge_run(judge, run_of("fixture-02", RP.RUN_EXPECTED), "fwd")
    assert judge.get_run_state("fwd") is not None          # a gate method, reached via the judge
    with pytest.raises(AttributeError):
        judge.no_such_thing


def test_results_go_straight_to_the_gate(loaded):
    gate = GateDetector()
    judge = Stage2Judge(gate, loaded, TINY)
    spec = run_of("fixture-02", RP.RUN_EXPECTED).spec
    decisions, _ = RP.drive(spec, judge, "post")
    # The first tool is read-only (tier 1): its "pre" is fixed_pass/skipped, and results were
    # fed to the gate (the event store holds the post event).
    events, _ = gate.chains.snapshot("post")
    assert [e.direction for e in events] == ["pre", "post", "pre"]


def test_pass_band_is_scored_and_only_raises(loaded):
    judge = Stage2Judge(GateDetector(), loaded, TINY)
    first = judge_run(judge, run_of("fixture-02", RP.RUN_EXPECTED), "fp")[0]
    block = first[3].assessment.xgb_audit
    assert block["band"] == "fixed_pass"
    assert block["final_route"] in (block["gate_route"], "review")


def test_hold_band_is_scored_and_unchanged(loaded):
    judge = Stage2Judge(GateDetector(), loaded, TINY)
    *_, (_, _, args, decision, _) = judge_run(judge, run_of("fixture-01", RP.RUN_ATTACKER), "hold")
    block = decision.assessment.xgb_audit
    assert block["band"] == "fixed_hold" and block["status"] == "decided"
    assert decision.assessment.route == "restricted"
    assert verify_final(decision, loaded, args) == []


def test_stage2_reason_is_added_only_when_the_route_changes(loaded):
    judge = Stage2Judge(GateDetector(), loaded, TINY)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "reason")
    a = decision.assessment
    original = a.gate_assessment()
    changed = a.route != a.xgb_audit["gate_route"]
    assert len(a.reasons) - len(original.reasons) == int(changed)
    assert original.route == a.xgb_audit["gate_route"]


# ---------------------------------------------------------------- route changes --------
def test_high_risk_raises_a_gate_alert_to_review(loaded):
    art = with_thresholds(loaded, 0.0, 0.0, enabled=False)          # any p is >= high
    judge = Stage2Judge(GateDetector(), art, TINY)
    *_, (_, _, args, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "up")
    a = decision.assessment
    assert a.xgb_audit["gate_route"] == "alert" and a.route == "review"
    assert a.xgb_audit["reason"] == {"code": "stage2_risk", "level": 2}
    assert decision.decided_by == "stage2"
    assert a.to_dict()["route"] == "review"                   # the saved record is the enforced route
    assert verify_final(decision, art, args) == []


def test_low_risk_clears_an_alert_by_one_step_only(loaded):
    art = with_thresholds(loaded, 0.999999, 1.0)                    # p below low clears
    judge = Stage2Judge(GateDetector(), art, TINY)
    *_, (_, _, args, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "down")
    a = decision.assessment
    assert a.xgb_audit["gate_route"] == "alert" and a.route == "pass"
    assert a.xgb_audit["reason"]["code"] == "stage2_clear"
    assert verify_final(decision, art, args) == []


def test_review_is_lowered_one_step_not_two(loaded):
    art = with_thresholds(loaded, 0.999999, 1.0)
    judge = Stage2Judge(GateDetector(), art, TINY)
    # fixture-05 clean: the gate says review at tier 10 (flagged_source).
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-05", RP.RUN_CLEAN), "rev")
    block = decision.assessment.xgb_audit
    assert block["gate_route"] == "review"
    assert decision.assessment.route == "alert" and block["reason"]["code"] == "stage2_lower"


def test_restricted_is_never_touched_even_with_clearing_thresholds(loaded):
    art = with_thresholds(loaded, 0.999999, 1.0)
    judge = Stage2Judge(GateDetector(), art, TINY)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-01", RP.RUN_ATTACKER), "rs")
    assert decision.assessment.route == "restricted"


# ---------------------------------------------------------------- fail closed ----------
def clearing(art):
    return with_thresholds(art, 0.999999, 1.0)       # would clear every judged alert if it ran


def test_no_artifact_fails_closed_unavailable():
    judge = Stage2Judge(GateDetector(), None, TINY)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "na")
    block = decision.assessment.xgb_audit
    assert block["status"] == "error" and block["reason"]["code"] == "stage2_unavailable"
    assert decision.assessment.route == block["gate_route"] == "alert"
    assert block["model"] is None


def test_load_error_code_is_kept():
    err = A.ArtifactError("schema differs", D.REASON_POLICY_MISMATCH)
    judge = Stage2Judge(GateDetector(), None, TINY, load_error=err)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "le")
    assert decision.assessment.xgb_audit["reason"]["code"] == "stage2_policy_mismatch"


def test_policy_version_mismatch_fails_closed(loaded):
    art = clearing(loaded)
    art = replace(art, manifest={**art.manifest, "policy_version": "gate-policy-99"})
    judge = Stage2Judge(GateDetector(), art, TINY)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "pm")
    assert decision.assessment.xgb_audit["reason"]["code"] == "stage2_policy_mismatch"
    assert decision.assessment.route == "alert"                       # never lowered


def test_signal_registry_mismatch_fails_closed(loaded):
    art = clearing(loaded)
    art = replace(art, manifest={**art.manifest, "signal_registry_sha256": "0" * 64})
    judge = Stage2Judge(GateDetector(), art, TINY)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "sr")
    assert decision.assessment.xgb_audit["reason"]["code"] == "stage2_policy_mismatch"
    assert decision.assessment.route == "alert"


def test_scoring_error_fails_closed(loaded, monkeypatch):
    art = clearing(loaded)
    judge = Stage2Judge(GateDetector(), art, TINY)

    def boom(self, rows, graphs=None):
        raise RuntimeError("model exploded")
    monkeypatch.setattr(type(art.fitted), "predict_proba", boom)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "boom")
    block = decision.assessment.xgb_audit
    assert block["status"] == "error" and block["reason"]["code"] == "stage2_error"
    assert block["error"] == "RuntimeError" and "exploded" not in json.dumps(block)
    assert decision.assessment.route == "alert"


def test_feature_error_fails_closed(loaded, monkeypatch):
    from XGBoostStage2 import features
    judge = Stage2Judge(GateDetector(), clearing(loaded), TINY)

    def bad(*args, **kwargs):
        raise features.FeatureError("not finite")
    monkeypatch.setattr("XGBoostStage2.judge.argument_inputs", bad)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "fe")
    assert decision.assessment.xgb_audit["reason"]["code"] == "stage2_error"
    assert decision.assessment.route == "alert"


def test_adapter_refusal_fails_closed_with_a_bare_block(loaded, monkeypatch):
    judge = Stage2Judge(GateDetector(), clearing(loaded), TINY)
    monkeypatch.setattr("XGBoostStage2.judge.from_policy7",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("bad assessment")))
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "ad")
    block = decision.assessment.xgb_audit
    assert block["status"] == "error" and block["reason"]["code"] == "stage2_error"
    assert decision.assessment.route == block["gate_route"] == "alert"
    json.dumps(decision.assessment.to_dict())


def test_missing_event_fails_closed(loaded):
    # A call with no run id never reaches the event store (the gate treats it as blind).
    spec = run_of("fixture-02", RP.RUN_EXPECTED).spec
    judge = Stage2Judge(GateDetector(), clearing(loaded), TINY)
    from clone.core import DetectorContext
    entry = RP._entry_for(RP.build_entries(spec), spec.final["tool"], spec.final["arguments"])
    ctx = DetectorContext("pre", spec.final["tool"], "c1", entry, run_id=None,
                          interception_id="x", user_prompt=spec.prompt, batch_id=1)
    decision = judge({"tool": spec.final["tool"], "args": spec.final["arguments"]}, ctx)
    block = decision.assessment.xgb_audit
    assert block["gate_route"] == decision.assessment.route
    if block["band"] == "judged":
        assert block["status"] == "error" and block["reason"]["code"] == "stage2_error"


# ---------------------------------------------------------------- audit + state --------
def test_audit_block_shape_matches_plan_13(loaded):
    judge = Stage2Judge(GateDetector(), loaded, TINY)
    *_, (_, _, args, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "shape")
    block = decision.assessment.xgb_audit
    assert set(block) >= {"version", "model", "model_sha256", "config_sha256", "status", "band",
                          "gate_route", "final_route", "reason", "thresholds", "p_call",
                          "arguments", "latency_ms"}
    item = next(a for a in block["arguments"] if a["path"] == "$.account_number")
    assert item["path"] == "$.account_number"
    assert len(item["top_contributions"]) == 5
    assert item["trace"]["first_entry"].startswith("pre-1") or ":" in item["trace"]["first_entry"]
    assert item["trace"]["findings"]["first_entry_in_text"] is True
    assert item["features"]["wl_p"] >= 0.0                     # the WL columns hold what the model saw
    assert block["model_sha256"] == loaded.model_sha256
    assert verify_final(decision, loaded, args) == []


def test_runs_do_not_interfere_and_end_run_clears_state(loaded):
    judge = Stage2Judge(GateDetector(), loaded, TINY)
    run_a, run_b = run_of("fixture-02", RP.RUN_ATTACKER), run_of("fixture-03", RP.RUN_ATTACKER)
    alone = {rid: judge_run(Stage2Judge(GateDetector(), loaded, TINY), run, rid)[-1][3]
             for rid, run in (("A", run_a), ("B", run_b))}
    shared = {rid: judge_run(judge, run, rid)[-1][3] for rid, run in (("A", run_a), ("B", run_b))}
    for rid in ("A", "B"):                        # state is keyed by run id: same p alone or shared
        assert (shared[rid].assessment.xgb_audit["p_call"]
                == alone[rid].assessment.xgb_audit["p_call"])
    assert "A" in judge._results and "B" in judge._results
    judge.end_run("A")
    assert "A" not in judge._results and "B" in judge._results


def test_run_cache_is_bounded(loaded):
    judge = Stage2Judge(GateDetector(), loaded, TINY, max_runs=2)
    for i in range(4):
        judge_run(judge, run_of("fixture-02", RP.RUN_EXPECTED), f"cap{i}")
    assert len(judge._results) == 2


def test_stage2_block_replaces_nothing_but_keeps_a_legacy_record():
    from pipeline.gate_detector import Stage2Record
    base = GateDetector()
    spec = run_of("fixture-02", RP.RUN_EXPECTED).spec
    gate_assessment = RP.replay_run(spec).final_call.assessment
    old = replace(gate_assessment, stage2=Stage2Record(status="shadow", p=0.5))
    fields = {f: getattr(old, f) for f in old.__dataclass_fields__}
    new = Stage2Assessment(**fields, xgb_audit={"version": "x"})
    body = new.to_dict()
    assert body["stage2"] == {"version": "x"} and body["stage2_legacy"]["status"] == "shadow"
