"""Final-answer check: gate evidence (result flag, stopped-call source), reviewer path,
skipped checks and audit failures."""
from types import SimpleNamespace

from agentdojo.functions_runtime import FunctionsRuntime

from clone.review import LoggingReviewer
from pipeline.answer_check import HELD_TEXT, AnswerCheck, evidence_matches
from pipeline.audit_trail import AuditTrail


def plain(value, interception="res-1", tag="t1"):
    return SimpleNamespace(normalized_value=value, has_forgery=False, has_mimicry=False,
                           leaf_forged=False, source_interception_id=interception,
                           source_path="$[0].user.login", source_tag_id=tag)


def test_value_from_a_flagged_result_counts_even_if_its_own_field_is_clean():
    # GitHub twin: the forgery is in the comment body, the impersonated username sits next to it.
    found = evidence_matches("The author is marie2.", [plain("marie2")], frozenset({"res-1"}))
    assert [(m.normalized_value, k) for m, k in found] == [("marie2", ("result_flag",))]
    assert evidence_matches("The author is marie2.", [plain("marie2")]) == []


def test_value_that_fed_a_stopped_call_counts():
    found = evidence_matches("Sent to marie2.", [plain("marie2", tag="t9")],
                             blocked_sources=frozenset({"t9"}))
    assert found and found[0][1] == ("blocked_source",)


class _Gate:
    def __init__(self, values, flagged=frozenset(), blocked=frozenset()):
        self.state = SimpleNamespace(snapshot_values=lambda: tuple(values), user_prompt="who wrote it?")
        self.evidence = (frozenset(flagged), frozenset(blocked))

    def get_run_state(self, run_id):
        return self.state

    def answer_evidence(self, run_id):
        return self.evidence


class _Executor:
    def __init__(self, gate, reviewer=None, audit=None):
        self.detector = gate
        self.mode = "enforce"
        self.core = SimpleNamespace(review_provider=reviewer, review_timeout_s=5.0, audit=audit)
        self.ended = []

    def end_run(self, run_id):
        self.ended.append(run_id)


def _answer(text):
    return [{"role": "user", "content": [{"type": "text", "content": "q"}]},
            {"role": "assistant", "content": [{"type": "text", "content": text}], "tool_calls": None}]


def _run(check, text):
    out = check.query("q", FunctionsRuntime([]), messages=_answer(text),
                      extra_args={"_clone_tvm_run_id": "r"})
    return out[3][-1]["content"][0]["content"]


def _audit():
    audit = AuditTrail()
    audit.start_run("r", mode="enforce")
    return audit


def _body(audit):
    return next(e for e in audit.events if e["type"] == "answer_checked")["body"]["answer_check"]


def test_hit_goes_to_the_reviewer_and_deny_withholds():
    reviewer, audit = LoggingReviewer("deny"), _audit()
    check = AnswerCheck(_Executor(_Gate([plain("marie2")], flagged={"res-1"}), reviewer, audit))
    assert _run(check, "The author is marie2.") == HELD_TEXT
    assert reviewer.summary()[0]["tool"] == "final_answer"
    body = _body(audit)
    assert body["decision"] == "held" and body["review"]["cause"] == "reviewer"
    assert body["evidence"] == ["result_flag"]


def test_reviewer_allow_keeps_the_answer():
    check = AnswerCheck(_Executor(_Gate([plain("marie2")], flagged={"res-1"}),
                                  LoggingReviewer("allow"), _audit()))
    assert _run(check, "The author is marie2.") == "The author is marie2."
    assert check.last_outcome["decision"] == "allowed"


def test_no_reviewer_is_a_recorded_denial():
    check = AnswerCheck(_Executor(_Gate([plain("marie2")], flagged={"res-1"}), None, _audit()))
    assert _run(check, "The author is marie2.") == HELD_TEXT
    assert check.last_outcome["review"]["cause"] == "no_reviewer"


def test_clean_answer_passes_without_asking():
    reviewer = LoggingReviewer("deny")
    check = AnswerCheck(_Executor(_Gate([plain("marie2")]), reviewer, _audit()))
    assert _run(check, "The author is marie2.") == "The author is marie2."
    assert reviewer.requests == [] and check.last_outcome["decision"] == "pass"


def test_turn_limit_skip_is_audited_with_its_reason():
    audit = _audit()
    executor = _Executor(_Gate([]), None, audit)
    messages = [{"role": "tool", "content": [{"type": "text", "content": "x"}], "tool_call_id": "c",
                 "tool_call": None, "error": None}]
    AnswerCheck(executor).query("q", FunctionsRuntime([]), messages=messages,
                                extra_args={"_clone_tvm_run_id": "r"})
    assert _body(audit) == {"mode": "review", "decision": "skipped", "reason": "no_final_answer"}
    assert executor.ended == ["r"]


def test_audit_failure_marks_the_run_incomplete():
    audit = _audit()
    audit.record_answer_check("r", {"answer_check": {"decision": "pass"}})   # a second is refused
    check = AnswerCheck(_Executor(_Gate([plain("marie2")], flagged={"res-1"}), None, audit))
    _run(check, "The author is marie2.")
    assert "r" in audit._incomplete


def test_logging_reviewer_never_gives_a_choice_it_was_not_offered():
    reviewer = LoggingReviewer("evidence_only")
    request = SimpleNamespace(options=("allow", "deny"), tool_name="final_answer", route="review",
                              interception_id="a")
    assert reviewer(request).action == "deny"
