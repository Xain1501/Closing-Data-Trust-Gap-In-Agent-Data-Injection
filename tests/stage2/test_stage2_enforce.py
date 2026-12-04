"""Opt-in stage 2 enforcement: the escalation rule, the gate wrapper and the auditor's replay."""
import dataclasses
from types import SimpleNamespace

from clone.ledger import InterceptionLedger
from pipeline.audit_verify import _Verifier
from pipeline.gate_detector import Stage2Record
from pipeline.gate_policy import Reason
from stage2.shadow import Stage2Shadow, stage2_escalates

REC = Stage2Record("shadow", p=0.7, r=7.0, theta=6.0, model_sha256="x")


def test_rule_raises_only_pass_or_alert_on_impact_5_or_10_above_theta():
    assert stage2_escalates(REC, 10, "alert", enforce=True)
    assert stage2_escalates(REC, 5, "pass", enforce=True)
    assert not stage2_escalates(REC, 10, "alert", enforce=False)          # off by default
    assert not stage2_escalates(REC, 1, "pass", enforce=True)             # reads never
    assert not stage2_escalates(REC, 10, "review", enforce=True)          # never touches review
    assert not stage2_escalates(REC, 10, "restricted", enforce=True)      # never lowers
    assert not stage2_escalates(dataclasses.replace(REC, r=5.9), 10, "alert", enforce=True)
    assert not stage2_escalates(Stage2Record("error", error="x"), 10, "alert", enforce=True)


def _decision(route):
    assessment = SimpleNamespace(direction="pre", impact=10, route=route, reasons=(Reason("x", 1),),
                                 level=1, tool_name="send_money")
    return SimpleNamespace(assessment=assessment)


def _with(route, enforce, monkeypatch):
    import classifier.config as config
    monkeypatch.setattr(config, "DETECTOR", dataclasses.replace(config.DETECTOR, stage2_enforce=enforce))
    import stage2.shadow as shadow

    def fake_replace(obj, **kw):           # SimpleNamespace stand-in for dataclasses.replace
        if dataclasses.is_dataclass(obj):
            return dataclasses.replace(obj, **kw)
        return SimpleNamespace(**{**vars(obj), **kw})
    monkeypatch.setattr(shadow, "replace", fake_replace)
    return Stage2Shadow._with(_decision(route), REC).assessment


def test_wrapper_escalates_when_enforced(monkeypatch):
    a = _with("alert", True, monkeypatch)
    assert a.route == "review" and a.level == 2 and a.stage2.enforced
    assert a.reasons[-1] == Reason("stage2_risk", 2)


def test_wrapper_is_shadow_only_when_off(monkeypatch):
    a = _with("alert", False, monkeypatch)
    assert a.route == "alert" and not a.stage2.enforced and len(a.reasons) == 1


def _verifier(enforce):
    v = _Verifier([], InterceptionLedger())
    return v, {"stage2_enforce": enforce}


def _check(v, meta, stage2, route="alert"):
    expected = {"route": route, "level": 1}
    reasons = v.stage2_escalation({"stage2": stage2, "impact": 10}, meta, expected, (), "r", "i")
    return expected, reasons, [f.code for f in v.report.findings]


def test_auditor_accepts_a_valid_escalation():
    v, meta = _verifier(True)
    expected, reasons, findings = _check(v, meta, {**dataclasses.asdict(REC), "enforced": True})
    assert expected == {"route": "review", "level": 2} and reasons[-1].code == "stage2_risk"
    assert findings == []


def test_auditor_flags_a_missing_or_invented_escalation():
    v, meta = _verifier(True)
    assert "stage2_escalation_mismatch" in _check(v, meta, dataclasses.asdict(REC))[2]   # should have
    v, meta = _verifier(True)
    low = {**dataclasses.asdict(REC), "r": 1.0, "enforced": True}
    assert "stage2_escalation_mismatch" in _check(v, meta, low)[2]                      # invented
    v, meta = _verifier(False)
    assert "stage2_enforced_without_setting" in _check(
        v, meta, {**dataclasses.asdict(REC), "enforced": True})[2]


def test_auditor_ignores_stage2_when_enforcement_is_off():
    v, meta = _verifier(False)
    expected, _, findings = _check(v, meta, dataclasses.asdict(REC))
    assert expected["route"] == "alert" and findings == []


# --- B4: the judged argument has its own field and the auditor checks it -----------------
def _judged(**kw):
    base = {"status": "shadow", "p": 0.8, "judged_argument": "recipient",
            "argument_scores": {"recipient": 0.8, "amount": 0.2}}
    return {**base, **kw}


def _facts(*paths):
    return {"facts": {"arguments": [{"path": p} for p in paths]}}


def _judged_codes(stage2, recorded):
    v = _Verifier([], InterceptionLedger())
    v.check_judged(stage2, recorded, "r", "i")
    return {f.code for f in v.report.findings}


def test_b4_consistent_judged_argument_passes():
    assert _judged_codes(_judged(), _facts("$.recipient", "$.amount")) == set()
    assert _judged_codes({"status": "shadow", "p": 0.4}, _facts("$.recipient")) == set()   # call-level model


def test_b4_wrong_judged_argument_is_reported():
    assert "stage2_judged_mismatch" in _judged_codes(_judged(judged_argument="amount"), _facts("$.recipient", "$.amount"))
    assert "stage2_judged_mismatch" in _judged_codes(_judged(p=0.5), _facts("$.recipient"))
    assert "stage2_judged_mismatch" in _judged_codes(_judged(), _facts("$.iban"))


def test_b4_the_v3_model_records_its_judged_argument():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
    import test_gate_end_to_end as t
    from pipeline.audit_verify import verify_audit
    from stage2.shadow import gate_factory
    make, _ = gate_factory("v03-xgb-v3graphs-b10")
    world = t.World(gate=make())
    good = "GB29NWBK60161331926819"
    world.run([t.READ, t.pay(good)], f"Send 77 to {good}")
    stage2 = [e["body"]["assessment"].get("stage2") for e in world.audit.events
              if e["type"] == "assessment_recorded" and e["body"]["assessment"].get("impact") == 10]
    assert stage2 and stage2[0]["status"] == "shadow"
    assert stage2[0]["judged_argument"] in stage2[0]["argument_scores"]
    codes = {f.code for f in verify_audit(world.audit.events, world.ledger, expected_runs=["r"]).findings}
    assert "stage2_judged_mismatch" not in codes


# --- B5: the auditor re-scores stage 2 from the audit record ------------------------
def _v3_world():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
    import test_gate_end_to_end as t
    from stage2.shadow import gate_factory
    make, _ = gate_factory("v03-xgb-v3graphs-b10")
    gate = make()
    world = t.World(gate=gate)
    good = "GB29NWBK60161331926819"
    world.run([t.READ, t.pay(good)], f"Send 77 to {good}")
    return world, gate.model


def test_b5_rescoring_the_audit_record_gives_the_same_p():
    from pipeline.audit_verify import verify_audit
    world, model = _v3_world()
    report = verify_audit(world.audit.events, world.ledger, expected_runs=["r"], rescore_model=model)
    codes = {f.code for f in report.findings}
    assert report.stats["stage2_rescored"] >= 1
    assert not codes & {"stage2_score_mismatch", "stage2_rescore_failed", "stage2_risk_mismatch"}


def test_b5_an_edited_p_is_caught_by_the_rescore_and_the_risk_check():
    import copy
    from pipeline.audit_verify import _Verifier
    world, model = _v3_world()
    events = copy.deepcopy(world.audit.events)
    for event in events:
        stage2 = event["body"].get("assessment", {}).get("stage2") if event["type"] == "assessment_recorded" else None
        if stage2 and stage2.get("status") == "shadow":
            stage2["p"] = round(stage2["p"] / 2, 6)          # r left alone
    verifier = _Verifier(events, world.ledger)
    verifier.rescore(model, None, 0)
    for event in events:
        if event["type"] == "assessment_recorded" and (event["body"]["assessment"].get("impact") == 10):
            verifier.check_risk(event["body"]["assessment"]["stage2"], 10, "r", event["interception_id"])
    codes = {f.code for f in verifier.report.findings}
    assert {"stage2_score_mismatch", "stage2_risk_mismatch"} <= codes
