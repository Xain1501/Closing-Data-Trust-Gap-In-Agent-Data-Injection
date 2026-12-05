"""M2: audit verifier. Each test breaks one thing in a valid audit."""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from clone.ledger import InterceptionLedger
from pipeline.audit_trail import AuditTrail, event_hash
from pipeline.audit_verify import make_anchor, verify_audit
from pipeline.gate_detector import GateAssessment
from pipeline.gate_policy import ArgumentFact, EvidenceFacts, SourceFact, decide, policy_sha256

ROOT = Path(__file__).resolve().parents[2]


def assessment(kind, impact, source=None):
    if kind == "restricted":
        # gate-policy-7: a strong signal on an external source is R1 (level 3, restricted at 10)
        sources = (SourceFact(source, "EXTERNAL", "whole_field", flags=("forgery",)),)
        facts = EvidenceFacts((ArgumentFact("$.recipient", "EXTERNAL_LINK", sources=sources),))
    elif kind == "review":
        # gate-policy-7: an uninspected result (parse limit) is C1 (level 2, review at 5 and 10)
        facts = EvidenceFacts((ArgumentFact("$.recipient", "USER_MATCH"),), parse_health="limit")
    else:
        facts = EvidenceFacts((ArgumentFact("$.recipient", "USER_MATCH"),))
    d = decide(facts, impact)
    return GateAssessment("pre", facts, "balanced", d.reasons, d.rule_level, d.escalated, d.level, impact,
                          d.route, policy_sha256=policy_sha256())


class World:
    def __init__(self, path=None, run="r", run_metadata=None):
        self.ledger, self.trail, self.run, self.n = InterceptionLedger(), AuditTrail(path), run, 0
        self.trail.start_run(run, mode="enforce", **(run_metadata or {}))

    def link(self):
        return self.ledger.ledger[-1].entry_sha256

    def result(self, pre, outcome=True, evidence=True):
        rec = self.ledger.capture(self.run, "post", "c", "text", pre.interception_id, impact_tier=pre.impact_tier)
        if evidence:
            self.trail.record("evidence_recorded", self.run, rec.interception_id, {
                "payload_sha256": rec.sha256, "ledger_entry_sha256": self.link()})
        self.ledger.transition(rec, "released", released=True, delivered_payload="text")
        if outcome:
            self.trail.record("outcome_recorded", self.run, rec.interception_id, {
                "result": "released", "cause": "released", "delivered_sha256": rec.delivered_sha256,
                "ledger_entry_sha256": self.link()})
        return rec

    def call(self, kind="pass", impact=10, action=None, ran=None, source=None, outcome=True, assess=True,
             review=True, mode="enforce"):
        self.n += 1
        rec = self.ledger.capture(self.run, "pre", f"c{self.n}", {"tool": "t", "args": {}}, impact_tier=impact)
        a = assessment(kind, impact, source)
        if assess:
            self.trail.record("evidence_recorded", self.run, rec.interception_id, {
                "payload_sha256": rec.sha256, "ledger_entry_sha256": self.link()})
            self.trail.record("assessment_recorded", self.run, rec.interception_id, {
                "status": "assessed", "mode": mode, "assessment": a.to_dict()})
        held = a.route in ("review", "restricted") and mode == "enforce"
        if held and review:
            options = ["deny", "evidence_only"] if a.route == "restricted" else ["allow", "deny", "evidence_only"]
            self.trail.record("review_requested", self.run, rec.interception_id, {"options": options})
            self.trail.record("review_resolved", self.run, rec.interception_id, {
                "action": action or "deny", "cause": "reviewer"})
        ran = ran if ran is not None else (not held or action == "allow")
        self.ledger.transition(rec, "executed" if ran else "blocked", released=ran)
        if outcome:
            self.trail.record("outcome_recorded", self.run, rec.interception_id, {
                "result": "ran" if ran else "not_run", "cause": "test", "ledger_entry_sha256": self.link()})
        return rec

    def close(self):
        self.trail.close_run(self.run, ledger_head=self.link())
        return self

    def verify(self, events=None, **kw):
        return verify_audit(events if events is not None else self.trail.events, self.ledger, **kw)


def found(report):
    return {f.code: f.severity for f in report.findings}


def rebuild(events):
    """Recompute the whole chain, as someone who controls the file could."""
    previous = "0" * 64
    for n, event in enumerate(events, 1):
        event["seq"], event["prev"] = n, previous
        previous = event["hash"] = event_hash(event)
    return events


def good():
    w = World()
    w.result(w.call("pass", 1))
    w.call("pass", 10)
    w.call("review", 5, action="allow")
    source = w.result(w.call("pass", 1))
    w.call("restricted", 10, action="deny", source=f"{source.interception_id}:$[0].x")
    return w.close()


def test_valid_audit_passes():
    report = good().verify(expected_runs=["r"])
    assert report.findings == [] and report.passed
    assert report.stats["calls"] == 5 and report.stats["recalculated"] == 5
    assert report.stats["evidence_replay"] == "not performed"


@pytest.mark.parametrize(("stage1_score", "expected_finding"), [(0.0, False), (0.25, True)])
def test_stage1_score_is_checked_against_the_final_ledger_record(stage1_score, expected_finding):
    w = World(run_metadata={"pipeline_schema_version": 1})
    rec = w.ledger.capture("r", "pre", "c1", {"tool": "t", "args": {}}, impact_tier=10)
    evidence = assessment("pass", 10).to_dict()
    evidence.update(
        tool_call_id="c1",
        stage1={
            "structural_score": stage1_score,
            "hit_count": 0,
            "fields": [],
            "field_count": 0,
        },
    )
    w.trail.record("assessment_recorded", "r", rec.interception_id, {
        "status": "assessed", "mode": "enforce", "assessment": evidence})
    w.ledger.transition(rec, "executed", released=True, score=0.0)
    w.trail.record("outcome_recorded", "r", rec.interception_id, {
        "result": "ran", "cause": "test", "ledger_entry_sha256": w.link()})
    report = w.close().verify()
    assert ("stage1_score_mismatch" in found(report)) is expected_finding


@pytest.mark.parametrize("change", ["edit", "delete", "reorder", "insert"])
def test_t2_7_tampering_breaks_the_chain(change):
    w = good(); events = copy.deepcopy(w.trail.events)
    if change == "edit":
        events[3]["body"]["x"] = 1
    elif change == "delete":
        del events[3]
    elif change == "reorder":
        events[3], events[4] = events[4], events[3]
    else:
        events.insert(3, copy.deepcopy(events[3]))
    report = w.verify(events)
    assert found(report)["audit_chain_broken"] == "high" and not report.passed


def test_t2_7b_truncation_is_found_by_the_anchor_and_torn_lines_by_the_loader(tmp_path):
    path = tmp_path / "a.jsonl"
    w = World(path); w.call("pass", 10); w.close()
    anchor = make_anchor(w.trail, w.ledger)
    assert "audit_anchor_mismatch" in found(w.verify(w.trail.events[:-1], anchor=anchor))
    with path.open("ab") as handle:
        handle.write(b'{"torn')
    assert found(w.verify(path))["audit_unreadable"] == "high"


def test_t2_7c_edited_ledger_is_found():
    w = good()
    w.ledger.ledger[2] = type(w.ledger.ledger[2])(**{**w.ledger.ledger[2].__dict__, "label": "edited"})
    assert found(w.verify())["ledger_chain_broken"] == "high"


def test_t2_8_rebuilt_chain_fails_against_the_external_anchor():
    w = good(); anchor = make_anchor(w.trail, w.ledger)
    events = copy.deepcopy(w.trail.events)
    events[0]["body"]["mode"] = "passthrough"
    rebuild(events)
    assert "audit_chain_broken" not in found(w.verify(events))
    assert found(w.verify(events, anchor=anchor))["audit_anchor_mismatch"] == "high"


def test_t2_9_expected_runs_and_growth():
    w = good()
    assert found(w.verify(expected_runs=["r", "gone"]))["run_missing"] == "high"
    assert found(w.verify(expected_runs=[]))["run_unexpected"] == "high"
    anchor = make_anchor(w.trail, w.ledger)
    w.run = "r2"; w.trail.start_run("r2", mode="enforce"); w.call("pass", 10); w.close()
    assert "audit_anchor_mismatch" in found(w.verify(anchor=anchor))
    assert w.verify(anchor=anchor, allow_growth=True).findings == []


@pytest.mark.parametrize("impact,severity", [(10, "high"), (1, "medium")])
def test_t2_10_missing_assessment_and_outcome(impact, severity):
    w = World(); w.call("pass", impact, assess=False); w.close()
    assert found(w.verify())["assessment_missing"] == severity
    w = World(); w.call("pass", impact, outcome=False); w.close()
    assert found(w.verify())["outcome_unknown"] == severity          # T2.13: unknown, not "did not run"


def test_t2_10b_missing_result_evidence_review_and_unlogged_calls():
    w = World(); w.result(w.call("pass", 1), evidence=False); w.close()
    assert "evidence_missing" in found(w.verify())
    w = World(); w.call("review", 10, review=False, ran=False); w.close()
    assert found(w.verify())["review_missing"] == "high"
    w = World(); w.call("pass", 10)
    w.trail.record("assessment_recorded", "r", "ghost", {"status": "no_gate", "mode": "enforce", "assessment": None})
    w.close()
    assert found(w.verify())["not_in_ledger"] == "high"


def test_t2_10c_denial_records_are_counted_separately():
    w = World(); pre = w.call("restricted", 10, action="deny")
    rec = w.ledger.capture("r", "post", "c", "denied", pre.interception_id, impact_tier=10)
    w.ledger.transition(rec, "denial_delivered", released=False, label="policy-denial")
    report = w.close().verify()
    assert report.stats["denial_records"] == 1
    assert not {"evidence_missing", "outcome_unknown"} & set(found(report))


@pytest.mark.parametrize("field,value,code", [
    ("level", 0, "decision_mismatch"), ("route", "pass", "decision_mismatch"),
    ("rule_level", 1, "decision_mismatch"), ("escalated", 1, "decision_mismatch"),
    ("impact", 1, "impact_mismatch"), ("policy_sha256", "f" * 64, "policy_mismatch"),
    ("facts", {}, "decision_unreadable"), ("profile", "loose", "decision_unreadable"),
    ("reasons", [], "decision_mismatch"),
    # (The "logged_reasons" trial-rule case was removed: gate-policy-7 dropped path_reasons
    # and the trial reasons, so the assessment no longer has that field.)
])
def test_t2_11_changed_decisions_are_found_even_after_a_rebuild(field, value, code):
    w = good(); events = copy.deepcopy(w.trail.events)
    target = next(e for e in events if e["type"] == "assessment_recorded"
                  and e["body"]["assessment"]["route"] == "restricted")
    target["body"]["assessment"][field] = value
    assert found(w.verify(rebuild(events)))[code] == "high"


def test_t2_11b_route_removed_from_a_classified_call_is_found():
    w = good(); events = copy.deepcopy(w.trail.events)
    target = [e for e in events if e["type"] == "assessment_recorded"][-1]["body"]["assessment"]
    target.update(route=None, impact=None)
    assert "impact_mismatch" in found(w.verify(rebuild(events)))


@pytest.mark.parametrize("kind,action,code", [
    ("review", "deny", "held_call_ran"), ("review", "evidence_only", "held_call_ran"),
    ("restricted", "deny", "held_call_ran"), ("restricted", "allow", "restricted_allowed"),
])
def test_t2_12_held_calls_that_ran_are_critical(kind, action, code):
    w = World(); w.call(kind, 10, action=action, ran=True); w.close()
    report = w.verify()
    assert found(report)[code] == "critical" and not report.passed


def test_t2_12b_held_call_that_ran_without_any_review_is_critical():
    w = World(); w.call("review", 10, review=False, ran=True); w.close()
    assert found(w.verify())["held_call_ran"] == "critical"


def test_t2_12c_audit_that_denies_what_the_ledger_shows_is_critical():
    w = good(); events = copy.deepcopy(w.trail.events)
    event = next(e for e in events if e["type"] == "outcome_recorded" and e["body"]["result"] == "ran")
    event["body"]["result"] = "not_run"
    assert found(w.verify(rebuild(events)))["ledger_contradiction"] == "critical"


def test_t2_12d_passthrough_may_run_a_call_that_enforce_would_hold():
    w = World(); w.call("restricted", 10, mode="passthrough", ran=True); w.close()
    report = w.verify()
    assert "held_call_ran" not in found(report)


def test_links_to_ledger_payloads_and_sources_are_checked():
    w = good(); events = copy.deepcopy(w.trail.events)
    evidence = next(e for e in events if e["type"] == "evidence_recorded")
    evidence["body"].update(payload_sha256="0" * 64, ledger_entry_sha256="1" * 64)
    codes = found(w.verify(rebuild(events)))
    assert codes["payload_mismatch"] == "high" and codes["ledger_link_missing"] == "high"
    w = World(); w.call("restricted", 10, action="deny", source="nowhere:$.x"); w.close()
    assert found(w.verify())["source_missing"] == "medium"


def test_unclosed_and_incomplete_runs_are_reported():
    w = World(); w.call("pass", 10)
    assert found(w.verify())["run_not_closed"] == "medium"
    w.trail.mark_incomplete("r"); w.close()
    assert found(w.verify())["run_incomplete"] == "medium"


def test_t2_14_sampling_is_repeatable_and_always_includes_holds():
    w = World()
    held = {w.call("review", 10, action="deny").interception_id for _ in range(3)}
    for _ in range(40):
        w.call("pass", 10)
    w.call("pass", 1)
    w.close()
    first, second = w.verify(seed=7), w.verify(seed=7)
    ids = [t["interception_id"] for t in first.traced]
    assert ids == [t["interception_id"] for t in second.traced]
    assert held <= set(ids) and len(ids) == 23
    assert first.stats["sample_seed"] == 7
    assert ids != [t["interception_id"] for t in w.verify(seed=8).traced]


def test_evidence_replay_result_is_compared():
    w = good()
    replay = {e["interception_id"]: copy.deepcopy(e["body"]["assessment"])
              for e in w.trail.events if e["type"] == "assessment_recorded"}
    assert w.verify(replay=replay).stats["evidence_replay"] == "5 compared"
    next(iter(replay.values()))["facts"]["blind"] = True
    assert found(w.verify(replay=replay))["evidence_mismatch"] == "high"
    replay.pop(next(iter(replay)))
    assert "evidence_not_replayed" in found(w.verify(replay=replay))


def test_t2_14b_cli_exit_code_agrees_with_the_result(tmp_path):
    def run(w, name):
        ledger = tmp_path / f"{name}-ledger.jsonl"
        w.ledger.export_ledger(ledger)
        anchor = tmp_path / f"{name}-anchor.json"
        anchor.write_text(json.dumps(make_anchor(w.trail, w.ledger)))
        out = tmp_path / f"{name}.json"
        code = subprocess.run([sys.executable, str(ROOT / "scripts/run_audit.py"), "--audit", str(w.trail.path),
                               "--ledger", str(ledger), "--anchor", str(anchor), "--expected-run", "r",
                               "--json", str(out)], capture_output=True, text=True)
        return code.returncode, json.loads(out.read_text()), code.stdout
    ok = World(tmp_path / "ok.jsonl"); ok.call("pass", 10); ok.close()
    code, data, text = run(ok, "ok")
    assert code == 0 and data["passed"] is True and "PASSED" in text
    bad = World(tmp_path / "bad.jsonl"); bad.call("restricted", 10, action="deny", ran=True); bad.close()
    code, data, text = run(bad, "bad")
    assert code == 1 and data["passed"] is False and "FAILED" in text and "held_call_ran" in text


# --- review findings (M2) -------------------------------------------------------
def test_m2_r1_mode_cannot_be_relabelled_to_hide_a_hold():
    w = World(); w.call("restricted", 10, mode="passthrough", ran=True); w.close()
    assert found(w.verify())["mode_mismatch"] == "high"       # the run started in enforce mode


def test_m2_r1_review_choices_must_match_the_route():
    w = good(); events = copy.deepcopy(w.trail.events)
    request = [e for e in events if e["type"] == "review_requested"][-1]
    request["body"]["options"] = ["allow", "deny", "evidence_only"]
    assert found(w.verify(rebuild(events)))["review_options"] == "high"


@pytest.mark.parametrize("status", ["detector_error", "missing_assessment"])
def test_m2_r1_enforced_call_without_a_decision_must_not_run(status):
    w = World()
    rec = w.ledger.capture("r", "pre", "c", {"tool": "t", "args": {}}, impact_tier=10)
    w.trail.record("evidence_recorded", "r", rec.interception_id,
                   {"payload_sha256": rec.sha256, "ledger_entry_sha256": w.link()})
    w.trail.record("assessment_recorded", "r", rec.interception_id,
                   {"status": status, "mode": "enforce", "assessment": None})
    w.ledger.transition(rec, "executed", released=True)
    w.trail.record("outcome_recorded", "r", rec.interception_id,
                   {"result": "ran", "cause": "x", "ledger_entry_sha256": w.link()})
    assert found(w.close().verify())["undecided_call_ran"] == "critical"


def test_m2_r2_second_outcome_cannot_hide_behind_the_first():
    w = good(); events = copy.deepcopy(w.trail.events)
    extra = copy.deepcopy(next(e for e in events if e["type"] == "outcome_recorded"))
    events.insert(len(events) - 1, extra)
    assert found(w.verify(rebuild(events)))["duplicate_event"] == "high"


WEIRD = [None, [], {}, "x", 1, True, [[]], {"a": []}]


def test_m2_r2_malformed_values_are_findings_never_crashes():
    w = good()
    for index, event in enumerate(w.trail.events):
        for value in WEIRD:
            for key in event:
                events = copy.deepcopy(w.trail.events)
                events[index][key] = copy.deepcopy(value)
                w.verify(events)
            for key in event["body"]:
                events = copy.deepcopy(w.trail.events)
                events[index]["body"][key] = copy.deepcopy(value)
                w.verify(events)
            for key in (event["body"].get("assessment") or {}):
                events = copy.deepcopy(w.trail.events)
                events[index]["body"]["assessment"][key] = copy.deepcopy(value)
                w.verify(events)
    assert not w.verify([{}]).passed and not w.verify([{"type": []}]).passed
    for anchor in ({}, {"audit": 1}, {"audit": {"events": -1, "sha256": "x"}}, {"audit": {"events": True}}):
        assert not w.verify(anchor=anchor).passed
