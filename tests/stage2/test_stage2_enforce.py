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
