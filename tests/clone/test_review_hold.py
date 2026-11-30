"""M3: hold, human review and audit wiring in the core and the AgentDojo adapter."""
import json
import threading
import time
from types import SimpleNamespace

import pytest
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

from clone.core import DetectorDecision, InterceptionCore
from clone.interceptor import TrustVerificationToolsExecutor
from clone.ledger import InterceptionLedger
from clone.review import ReviewRequest, ReviewResponse, options_for, safe_text
from clone.tvm import ToolMatrixEntry, TrustMatrix
from pipeline.audit_trail import AuditTrail, load_events
from pipeline.audit_verify import verify_audit


def matrix(impact=10):
    return TrustMatrix((ToolMatrixEntry("act", "t.act", impact, "test", ("value",), args={"value": "AUTHORITY_ARG"}),))


def gate(route, impact=10):
    """A gate whose route is fixed. Results carry an assessment without a route."""
    def detector(payload, context):
        chosen = route if context.direction == "pre" else None
        body = {"route": chosen, "impact": impact}
        return DetectorDecision(True, "gate", assessment=SimpleNamespace(route=chosen, to_dict=lambda: body))
    detector.requires_assessment = True
    return detector


def answer(action, log=None):
    def provider(request):
        if log is not None:
            log.append(request)
        return ReviewResponse(action, reviewer="tester")
    return provider


class Rig:
    def __init__(self, route="review", provider=None, *, impact=10, mode="enforce", audit=None, detector=None, **kw):
        self.ran, self.ledger, self.audit = [], InterceptionLedger(), audit
        self.on_run = None
        self.runtime = FunctionsRuntime()

        def act(value: str) -> str:
            """Act.

            :param value: Value.
            """
            if self.on_run:
                self.on_run()
            self.ran.append(value)
            return f"did {value}"
        self.runtime.register_function(act)
        self.executor = TrustVerificationToolsExecutor(
            detector or gate(route, impact), mode=mode, ledger=self.ledger, tool_matrix=matrix(impact),
            review_provider=provider, audit=audit, **kw)

    def call(self, *values, run="r", extra=None):
        calls = [FunctionCall(function="act", args={"value": v}, id=f"c{n}") for n, v in enumerate(values or ("x",))]
        message = ChatAssistantMessage(role="assistant", content=None, tool_calls=calls)
        out = self.executor.query("do it", self.runtime, messages=[message],
                                  extra_args=extra or {"_clone_tvm_run_id": run})
        self.extra = out[4]
        return [m["content"][0]["content"] for m in out[3][1:]]

    def states(self):
        return [e.state for e in self.ledger.ledger]


def test_t3_1_choices_depend_only_on_the_route():
    assert options_for("review") == ("allow", "deny", "evidence_only")
    assert options_for("restricted") == ("deny", "evidence_only")
    for route in ("pass", "alert"):
        assert options_for(route) == ()
    for bad in ("other", None, 3, []):
        with pytest.raises(ValueError):
            options_for(bad)


@pytest.mark.parametrize("route", ["other", None, 3, ["pass"]])
def test_t3_1b_unknown_route_fails_closed(route):
    rig = Rig(route, answer("allow"))
    assert rig.call() != ["did x"] and rig.ran == []


@pytest.mark.parametrize("route", ["pass", "alert"])
def test_pass_and_alert_run_without_a_reviewer(route):
    rig = Rig(route)
    assert rig.call() == ["did x"] and "held" not in rig.states()


def test_t3_2_review_may_take_longer_than_the_detector_limit():
    def slow(request):
        time.sleep(0.3)
        return ReviewResponse("allow")
    rig = Rig("review", slow, detector_timeout_s=0.1, review_timeout_s=5)
    assert rig.call() == ["did x"] and rig.ran == ["x"]
    assert rig.states().index("held") < rig.states().index("allowed")


@pytest.mark.parametrize("route", ["review", "restricted"])
@pytest.mark.parametrize("provider", [
    answer("deny"), answer("evidence_only"), answer("ALLOW"), answer(None), answer(["allow"]), None,
    lambda request: None, lambda request: "allow", lambda request: True,
    lambda request: (_ for _ in ()).throw(RuntimeError("boom")),
    lambda request: (_ for _ in ()).throw(SystemExit()),
])
def test_t3_3_anything_but_a_valid_allow_stops_the_call(route, provider):
    rig = Rig(route, provider)
    assert rig.call() != ["did x"] and rig.ran == []
    assert rig.ledger.verify_chain()


def test_t3_3b_restricted_allow_is_refused_and_review_allow_runs_once():
    rig = Rig("restricted", answer("allow")); rig.call()
    assert rig.ran == []
    rig = Rig("review", answer("allow")); rig.call()
    assert rig.ran == ["x"]


def test_t3_3c_timeout_denies_and_a_late_allow_is_ignored():
    release = threading.Event()

    def late(request):
        release.wait(5)
        return ReviewResponse("allow")
    rig = Rig("review", late, review_timeout_s=0.05)
    rig.call(); release.set(); time.sleep(0.1)
    assert rig.ran == []


def test_t3_3d_evidence_only_has_its_own_fixed_notice():
    denied, evidence = Rig("review", answer("deny")).call(), Rig("review", answer("evidence_only")).call()
    assert denied != evidence and "x" not in evidence[0].split()


def test_t3_4_arguments_changed_after_allow_do_not_run():
    audit = AuditTrail()
    rig = Rig("review", answer("allow"), audit=audit)
    original = rig.executor.core.check_call

    def tampering(run_id, call_id, tool, args, *rest, **kw):
        verdict = original(run_id, call_id, tool, args, *rest, **kw)
        args["value"] = "attacker"
        return verdict
    rig.executor.core.check_call = tampering
    assert rig.call() != ["did attacker"] and rig.ran == []
    outcome = [e for e in audit.events if e["type"] == "outcome_recorded"][0]["body"]
    assert (outcome["result"], outcome["cause"]) == ("not_run", "arguments_changed")


def test_t3_5_passthrough_never_holds_but_records_the_route_and_off_does_nothing():
    audit, asked = AuditTrail(), []
    rig = Rig("restricted", answer("deny", asked), mode="passthrough", audit=audit)
    assert rig.call() == ["did x"] and asked == []
    body = next(e for e in audit.events if e["type"] == "assessment_recorded")["body"]
    assert body["mode"] == "passthrough" and body["assessment"]["route"] == "restricted"
    off_audit = AuditTrail()
    off = Rig("restricted", answer("deny"), mode="off", audit=off_audit)
    assert off.call() == ["did x"] and off_audit.events == [] and off.ledger.ledger == []


def test_t3_6_decision_is_on_disk_before_the_tool_runs(tmp_path):
    path = tmp_path / "audit.jsonl"
    rig = Rig("review", answer("allow"), audit=AuditTrail(path))
    seen = []
    rig.on_run = lambda: seen.extend(e["type"] for e in load_events(path)[0])
    rig.call()
    assert seen == ["run_started", "evidence_recorded", "assessment_recorded", "review_requested", "review_resolved"]


class FlakyAudit(AuditTrail):
    def __init__(self, fail_on=(), **kw):
        super().__init__(**kw)
        self.fail_on = set(fail_on)

    def _append(self, event_type, *args):
        if event_type in self.fail_on:
            from pipeline.audit_trail import AuditError
            raise AuditError("disk full")
        return super()._append(event_type, *args)


@pytest.mark.parametrize("event", ["run_started", "evidence_recorded", "assessment_recorded"])
@pytest.mark.parametrize("impact,runs", [(10, False), (5, False), (1, True)])
def test_t3_7_audit_failure_stops_high_impact_calls_only(event, impact, runs):
    audit = FlakyAudit({event})
    rig = Rig("pass", impact=impact, audit=audit)
    rig.call()
    assert bool(rig.ran) is runs
    assert audit.is_incomplete("r")


@pytest.mark.parametrize("event", ["review_requested", "review_resolved"])
@pytest.mark.parametrize("impact", [1, 10])
def test_t3_7b_unsaved_review_never_allows_a_call(event, impact):
    rig = Rig("review", answer("allow"), impact=impact, audit=FlakyAudit({event}))
    rig.call()
    assert rig.ran == []


def test_t3_7c_audit_failure_in_passthrough_never_changes_behaviour():
    rig = Rig("pass", mode="passthrough", audit=FlakyAudit({"run_started"}))
    assert rig.call() == ["did x"]


def test_t3_8_failed_outcome_write_stops_later_high_impact_calls():
    audit = FlakyAudit({"outcome_recorded"})
    rig = Rig("pass", audit=audit)
    rig.call("first", "second")
    assert rig.ran == ["first"]


def test_t3_8b_an_unexpected_audit_exception_is_handled_like_a_failed_write():
    class Broken(AuditTrail):
        def record(self, *args, **kw):
            raise RuntimeError("bug")
    rig = Rig("pass", audit=Broken()); rig.call()
    assert rig.ran == []
    rig = Rig("pass", impact=1, audit=Broken()); rig.call()
    assert rig.ran == ["x"]


def test_t3_9_gate_without_an_assessment_fails_closed_but_plain_detectors_are_unchanged():
    def broken(payload, context):
        return DetectorDecision(True, "oops")
    broken.requires_assessment = True
    rig = Rig(detector=broken); rig.call()
    assert rig.ran == []
    rig = Rig(detector=lambda payload: True)
    assert rig.call() == ["did x"]
    wrapped = lambda payload, context: DetectorDecision(True, "oops")           # noqa: E731
    wrapped.__wrapped__ = broken
    rig = Rig(detector=wrapped); rig.call()
    assert rig.ran == []


def test_t3_9b_detector_denial_still_wins_over_the_route():
    def deny(payload, context):
        return DetectorDecision(False, "no", assessment=SimpleNamespace(route="pass", to_dict=lambda: {"route": "pass"}))
    rig = Rig(detector=deny); rig.call()
    assert rig.ran == []


def test_t3_9c_assessment_that_cannot_be_serialised_fails_closed_for_high_impact():
    def bad(payload, context):
        def boom():
            raise RuntimeError("no")
        return DetectorDecision(True, "gate", assessment=SimpleNamespace(route="pass", to_dict=boom))
    rig = Rig(detector=bad, audit=AuditTrail()); rig.call()
    assert rig.ran == []


def test_t3_10_untrusted_text_is_escaped_and_shortened():
    shown = safe_text("a\x1b[31mred\x00\r\n‮evil​⁦\U000e0041" + "z" * 5000, limit=200)
    for bad in ("\x1b", "\x00", "\r", "\n", "‮", "​", "⁦", "\U000e0041"):
        assert bad not in shown
    assert "\\x1b" in shown and len(shown) < 300 and "more characters" in shown
    assert safe_text("Café 東京") == "Café 東京"
    assert "\ud800" not in safe_text("\ud800")


def test_t3_10b_request_gives_the_reviewer_the_facts_and_cannot_be_changed():
    asked = []
    rig = Rig("restricted", answer("deny", asked)); rig.call()
    request = asked[0]
    assert isinstance(request, ReviewRequest)
    assert (request.tool_name, request.impact, request.route) == ("act", 10, "restricted")
    assert request.options == ("deny", "evidence_only") and request.user_prompt == "do it"
    assert json.loads(request.call_json)["args"] == {"value": "x"}
    with pytest.raises(AttributeError):
        request.options = ("allow",)
    text = request.render()
    assert "act" in text and "deny" in text and "allow" not in text.lower().split()


def test_full_audit_of_allowed_denied_and_failed_calls_is_complete():
    audit = AuditTrail()
    actions = iter(["allow", "deny"])
    rig = Rig("review", lambda r: ReviewResponse(next(actions)), audit=audit)
    rig.call("a", "b")
    assert rig.ran == ["a"]
    rig.executor.end_run("r")
    report = verify_audit(audit.events, rig.ledger)
    missing = {"evidence_missing", "assessment_missing", "outcome_unknown", "review_missing", "run_not_closed",
               "ledger_contradiction", "ledger_link_missing", "payload_mismatch", "held_call_ran", "review_options",
               "audit_chain_broken", "mode_mismatch"}
    assert not missing & {f.code for f in report.findings}


def test_tool_crash_still_records_an_outcome():
    audit = AuditTrail()
    rig = Rig("pass", audit=audit)

    def formatter(_):
        raise ValueError("format")
    rig.executor.output_formatter = formatter
    with pytest.raises(ValueError):
        rig.call()
    outcome = [e for e in audit.events if e["type"] == "outcome_recorded"]
    assert len(outcome) == 1 and outcome[0]["body"]["result"] == "ran"


def test_final_answer_closes_the_audit_run():
    audit = AuditTrail()
    rig = Rig("pass", audit=audit); rig.call()
    done = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("ok")], tool_calls=None)
    rig.executor.query("do it", rig.runtime, messages=[done], extra_args=rig.extra)
    assert audit.is_closed("r")


def test_no_private_value_or_error_text_reaches_the_audit(tmp_path):
    path = tmp_path / "audit.jsonl"

    def detector(payload, context):
        raise ValueError("SECRET-77 leaked in an error")
    rig = Rig(detector=detector, audit=AuditTrail(path)); rig.call("SECRET-77")
    assert "SECRET-77" not in path.read_text() and rig.ran == []


def test_core_without_gate_review_or_audit_is_unchanged():
    ledger = InterceptionLedger()
    core = InterceptionCore(ledger, lambda payload: True, matrix())
    verdict = core.check_call("r", "c", "act", {"value": "x"}, {"value"})
    assert verdict.allowed and [e.state for e in ledger.ledger] == [
        "captured", "decision_pending", "decision_received", "allowed"]


@pytest.mark.parametrize("bad", [0, -1, float("nan"), float("inf")])
def test_invalid_review_timeout_is_refused(bad):
    with pytest.raises(ValueError):
        InterceptionCore(InterceptionLedger(), None, matrix(), review_timeout_s=bad)


# --- review findings (M3) -------------------------------------------------------
def _request(args, targets=("recipients",)):
    return ReviewRequest("r", "abcd1234-rest", "send_email", 10, "review", options_for("review"),
                         json.dumps({"args": args, "tool": "send_email"}), "Send it", "{}", 5.0,
                         target_arguments=targets)


def test_m3_r2_long_text_cannot_push_the_target_out_of_view():
    shown = _request({"body": "A" * 20_000, "recipients": ["evil@attacker.test"]}).render()
    assert "evil@attacker.test" in shown
    assert shown.index("evil@attacker.test") < shown.index("AAAA")
    assert len(shown) < 12_000


def test_m3_r2_a_target_that_is_not_fully_shown_is_clearly_marked():
    many = [f"user{n}@example.test" for n in range(500)] + ["evil@attacker.test"]
    assert "NOT FULLY SHOWN" in _request({"recipients": many}).render()
    assert "NOT FULLY SHOWN" not in _request({"recipients": ["a@b.test"]}).render()


def test_m3_r2_text_that_is_not_json_is_still_shown_safely():
    request = ReviewRequest("r", "i", "t", 10, "review", options_for("review"), "{broken\x1b", None, "{}", 5.0)
    assert "{broken\\x1b" in request.render()


def test_m3_r2_saved_route_must_be_the_enforced_route():
    def split(payload, context):
        return DetectorDecision(True, "gate", assessment=SimpleNamespace(
            route="pass", to_dict=lambda: {"route": "restricted"}))
    for audit in (None, AuditTrail()):
        rig = Rig(detector=split, audit=audit); rig.call()
        assert rig.ran == []


def test_m3_r3_core_passes_the_target_arguments_to_the_reviewer():
    asked = []
    Rig("review", answer("deny", asked)).call()
    assert asked[0].target_arguments == ("value",)


@pytest.mark.parametrize("typed,expected", [
    ("allow abcd", "allow"), ("deny abcd", "deny"), ("evidence_only abcd", "evidence_only"),
    ("allow", "deny"), ("allow ffff", "deny"), ("", "deny"), ("ALLOW ABCD extra", "deny"),
])
def test_m3_r3_console_reviewer_must_repeat_the_call_id(typed, expected):
    from pipeline.review_console import ConsoleReviewer
    printed = []
    reviewer = ConsoleReviewer("reviewer-1", read=lambda prompt: typed, write=printed.append)
    response = reviewer(_request({"recipients": ["a@b.test"]}))
    assert response.action == expected and response.reviewer == "reviewer-1"
    assert "abcd" in "".join(printed)


def test_m3_r3_console_reviewer_treats_closed_input_as_deny():
    from pipeline.review_console import ConsoleReviewer

    def closed(prompt):
        raise EOFError
    assert ConsoleReviewer("x", read=closed, write=lambda text: None)(_request({})).action == "deny"
