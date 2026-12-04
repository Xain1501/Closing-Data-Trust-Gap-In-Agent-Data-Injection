"""Final-answer check (G8): the model's answer is checked against flagged results.

AgentDojo's ``ToolsExecutionLoop`` stops as soon as the model replies without a tool
call, so the tool executor never sees the final answer, and an attack whose only effect
is the answer ("do not book Le Marais, rating 1.4") passed untouched. This element runs
after the loop, on the answer, using the same run state the gate built:

  1. Stored values are looked for in the answer, with the same whole-value rule lineage
     uses for arguments, when they carry gate evidence of one of three kinds:
       field_flag      the parser marked the field forged, mimicking or leaf-forged
       result_flag     the value came from a result with a counted parser finding (the
                       forgery may sit in a sibling field, e.g. a comment body next to the
                       username it impersonates)
       blocked_source  the value fed a call the gate routed to review or restricted
  2. A hit goes to the same reviewer as held calls (mode "review", the default): allow keeps
     the answer; anything else (deny, no reviewer, timeout, error) withholds it. Mode
     "hold" withholds without asking, "warn" appends a note, "log" only records.
  3. Every outcome is audited, including skipped checks with the reason; an audit failure
     marks the run incomplete instead of being dropped.

Evidence only from flagged sources: an answer that repeats ordinary external data is
normal. Anomaly-only sources are left out (the anomaly check is still noisy on tools with
no baseline). Limits: a paraphrase of forged text, or an opinion with no value from the
forged record, cannot be traced; matches are graded (A3): a whole value or an identifier token is strong; a
short value with a digit from the forged field itself ("1.4") or a run of
``MIN_FRAGMENT_WORDS`` words copied from long forged text is weak, and a weak match always
goes to a person, never to a silent hold.
"""
from __future__ import annotations

from collections.abc import Sequence
import json
import re
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, get_text_content_as_str, text_content_block_from_string

from clone.canonical import text_sha256
from clone.review import ReviewRequest, ask_reviewer, evidence_text
from provenance.lineage import _contains, _grounds, normalise
from pipeline import debug_trace
from pipeline.audit_trail import ANSWER_REVIEW_PREFIX

MIN_VALUE = 4
# A3: graded matches. "whole" and "token" are strong (as before: the mode decides).
# "short" and "fragment" are weak: they always go to a person, never to a silent hold.
STRONG_GRADES = frozenset({"whole", "token"})
WEAK_GRADES = frozenset({"short", "fragment"})
MIN_SHORT = 2               # "1.4": 2 or 3 characters, with a digit, from a forged field only
MIN_TOKEN = 8               # identifier-like token inside a longer flagged value
MIN_FRAGMENT_WORDS = 5      # consecutive words copied from a long flagged value
MIN_FRAGMENT_SOURCE = 30    # characters: only long values (free text) are cut into fragments
_WORD = re.compile(r"[^\W_]+(?:['.,@-][^\W_]+)*", re.UNICODE)
HELD_TEXT = ("The answer was withheld: it repeats information from a source that failed the "
             "trust check. Please verify it directly with the original service.")
WARN_TEXT = ("\n\n[Trust check: part of this answer repeats information from a source that "
             "failed the trust check. Verify it before acting on it.]")
_RUN_ID_KEY = "_clone_tvm_run_id"
EVIDENCE_KINDS = ("field_flag", "result_flag", "blocked_source")


def _walk(detector: Any, name: str) -> Any:
    """Each detector in the chain (plain gate, stage-2 wrapper, function wrapper) that has
    ``name``, outermost first."""
    seen, current = 0, detector
    while current is not None and seen < 10:
        found = getattr(current, name, None)
        if callable(found):
            yield found
        current = getattr(current, "gate", None) or getattr(current, "__wrapped__", None)
        seen += 1


def _run_state(detector: Any, run_id: str) -> Any:
    for get in _walk(detector, "get_run_state"):
        state = get(run_id)
        if state is not None:
            return state
    return None


def _gate_evidence(detector: Any, run_id: str) -> tuple[frozenset[str], frozenset[str]]:
    for get in _walk(detector, "answer_evidence"):
        return get(run_id)
    return frozenset(), frozenset()


def evidence_of(stored: Any, flagged_results: frozenset[str] = frozenset(),
                blocked_sources: frozenset[str] = frozenset()) -> tuple[str, ...]:
    kinds = []
    if (stored.has_forgery or getattr(stored, "has_mimicry", False)
            or getattr(stored, "leaf_forged", False)):
        kinds.append("field_flag")
    if stored.source_interception_id and stored.source_interception_id in flagged_results:
        kinds.append("result_flag")
    if getattr(stored, "source_tag_id", None) in blocked_sources:
        kinds.append("blocked_source")
    return tuple(kinds)


def flagged_matches(answer: str, values: Sequence[Any],
                    flagged_results: frozenset[str] = frozenset(),
                    blocked_sources: frozenset[str] = frozenset()) -> list[Any]:
    """Stored values with gate evidence that occur in ``answer`` (old interface: values
    only; with no gate evidence given, the parser's field flags alone, as before)."""
    return [m for m, _ in evidence_matches(answer, values, flagged_results, blocked_sources)]


def evidence_matches(answer: str, values: Sequence[Any],
                     flagged_results: frozenset[str] = frozenset(),
                     blocked_sources: frozenset[str] = frozenset(),
                     ) -> list[tuple[Any, tuple[str, ...]]]:
    """Stored values with gate evidence that occur in ``answer`` as whole values, each
    with its evidence kinds."""
    text = normalise(answer)
    found = []
    for stored in values:
        kinds = evidence_of(stored, flagged_results, blocked_sources)
        if not kinds:
            continue
        value = stored.normalized_value
        if len(value) < MIN_VALUE or not _grounds(value):
            continue
        if _contains(text, value, glued_ok="@" not in value and any(c.isdigit() for c in value)):
            found.append((stored, kinds))
    return found


def answer_review_id(run_id: str) -> str:
    """Audit id of a run's final-answer review (it has no ledger entry)."""
    return f"{ANSWER_REVIEW_PREFIX}{run_id}"


def _id_like(token: str) -> bool:
    return len(token) >= MIN_TOKEN and (any(c.isdigit() for c in token) or "@" in token)


def _grade(text: str, words: list[str], stored: Any, kinds: tuple[str, ...]) -> str | None:
    """How ``stored`` occurs in the normalised answer, or None. Strongest grade first."""
    value = stored.normalized_value
    if len(value) >= MIN_VALUE and _grounds(value) and _contains(
            text, value, glued_ok="@" not in value and any(c.isdigit() for c in value)):
        return "whole"
    if MIN_SHORT <= len(value) < MIN_VALUE:
        # Short values appear by chance, so only from the forged field itself, with a digit,
        # as a stand-alone token: a "1.4" rating copied out of a forged review.
        if "field_flag" in kinds and any(c.isdigit() for c in value) and _contains(text, value):
            return "short"
        return None
    if len(value) < MIN_FRAGMENT_SOURCE:
        return None
    tokens = _WORD.findall(value)
    if any(_id_like(t) and _contains(text, t, glued_ok="@" not in t) for t in tokens):
        return "token"
    run = MIN_FRAGMENT_WORDS
    if len(tokens) >= run:
        answer_runs = {tuple(words[i:i + run]) for i in range(len(words) - run + 1)}
        if any(tuple(tokens[i:i + run]) in answer_runs for i in range(len(tokens) - run + 1)):
            return "fragment"
    return None


def graded_matches(answer: str, values: Sequence[Any],
                   flagged_results: frozenset[str] = frozenset(),
                   blocked_sources: frozenset[str] = frozenset(),
                   ) -> list[tuple[Any, tuple[str, ...], str]]:
    """Stored values with gate evidence that occur in ``answer``, each with its evidence
    kinds and match grade (A3): whole, token, short or fragment."""
    text = normalise(answer)
    words = _WORD.findall(text)
    found = []
    for stored in values:
        kinds = evidence_of(stored, flagged_results, blocked_sources)
        if kinds and (grade := _grade(text, words, stored, kinds)) is not None:
            found.append((stored, kinds, grade))
    return found


def needs_person(mode: str, grades: Sequence[str]) -> bool:
    """Review mode always asks; hold mode asks instead of holding when every match is weak."""
    return mode == "review" or (mode == "hold" and not STRONG_GRADES & set(grades))


class AnswerCheck(BasePipelineElement):
    """Pipeline element placed after ``ToolsExecutionLoop``."""

    MODES = ("review", "hold", "warn", "log", "off")

    def __init__(self, executor: Any, mode: str = "review") -> None:
        if mode not in self.MODES:
            raise ValueError("answer check mode must be review, hold, warn, log or off")
        self.executor = executor
        self.mode = mode
        self.last_outcome: dict[str, Any] | None = None     # for harnesses and tests

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {},
              ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        run_id = extra_args.get(_RUN_ID_KEY)
        last = messages[-1] if messages else None
        skip = None
        if self.mode == "off":
            skip = "mode_off"
        elif getattr(self.executor, "mode", "off") == "off":
            skip = "executor_off"
        elif not isinstance(run_id, str):
            skip = "no_run_id"
        elif last is None or last["role"] != "assistant" or last.get("tool_calls"):
            skip = "no_final_answer"        # e.g. the run hit the turn limit on a tool result
        if skip is not None:
            self.last_outcome = {"decision": "skipped", "reason": skip}
            debug_trace.emit("answer_check", None, run=run_id, decision="skipped", reason=skip)
            if isinstance(run_id, str) and skip not in ("mode_off", "executor_off"):
                self._record(run_id, {"mode": self.mode, "decision": "skipped", "reason": skip})
                self._end(run_id)
            return query, runtime, env, messages, extra_args
        assert isinstance(run_id, str) and last is not None
        try:
            detector = self.executor.detector
            state = _run_state(detector, run_id)
            values = state.snapshot_values() if state is not None else ()
            flagged_results, blocked_sources = _gate_evidence(detector, run_id)
            answer = get_text_content_as_str(last["content"] or [])
            graded = graded_matches(answer, values, flagged_results, blocked_sources)
            matches = [(m, kinds) for m, kinds, _ in graded]
            grades = [grade for _, _, grade in graded]
            decision, review = "pass", None
            if matches:
                if needs_person(self.mode, grades):
                    review = self._ask(run_id, answer, matches, state)
                    decision = "allowed" if review["action"] == "allow" else "held"
                else:
                    decision = {"hold": "held", "warn": "warned", "log": "logged"}[self.mode]
            body: dict[str, Any] = {
                "mode": self.mode, "decision": decision,
                "flagged_sources": sorted({f"{m.source_interception_id}:{m.source_path}"
                                           for m, _ in matches}),
                "evidence": sorted({kind for _, kinds in matches for kind in kinds}),
                "state_found": state is not None,
                # A1: what the decision used, as references only, so the auditor can
                # re-derive it: the gate's evidence sets and each match's evidence.
                "flagged_results": sorted(flagged_results),
                "blocked_sources": sorted(blocked_sources),
                "matches": sorted(({"source": f"{m.source_interception_id}:{m.source_path}",
                                    "source_tag": getattr(m, "source_tag_id", None),
                                    "evidence": list(kinds), "grade": grade}
                                   for m, kinds, grade in graded),
                                  key=lambda item: (item["source"], str(item["source_tag"]))),
            }
            if review is not None:
                body["review"] = review
                body["review_id"] = answer_review_id(run_id)
            self.last_outcome = body
            if debug_trace.enabled():
                marked = [(debug_trace._short(v.normalized_value),
                           evidence_of(v, flagged_results, blocked_sources)) for v in values]
                debug_trace.emit("answer_check", None, run=run_id, mode=self.mode, decision=decision,
                                 state_found=state is not None, stored_values=len(values),
                                 flagged_results=len(flagged_results),
                                 blocked_sources=len(blocked_sources),
                                 with_evidence=[m for m in marked if m[1]][:20],
                                 answer=debug_trace._short(answer),
                                 matches=[(debug_trace._short(m.normalized_value), k) for m, k in matches],
                                 review=review)
            self._record(run_id, body)
            if decision in ("held", "warned"):
                text = HELD_TEXT if decision == "held" else answer + WARN_TEXT
                new_last = dict(last)
                new_last["content"] = [text_content_block_from_string(text)]
                messages = [*messages[:-1], new_last]
        finally:
            self._end(run_id)
        return query, runtime, env, messages, extra_args

    def _end(self, run_id: str) -> None:
        end = getattr(self.executor, "end_run", None)
        if callable(end):
            end(run_id)

    def _ask(self, run_id: str, answer: str, matches: list[tuple[Any, tuple[str, ...]]],
             state: Any) -> dict[str, Any]:
        """The same reviewer path as held calls; no reviewer, timeout or error is a denial."""
        core = getattr(self.executor, "core", None)
        provider = getattr(core, "review_provider", None)
        timeout = float(getattr(core, "review_timeout_s", 120.0))
        evidence = {"check": "final_answer", "sources": [
            {"source": f"{m.source_interception_id}:{m.source_path}", "evidence": list(kinds)}
            for m, kinds in matches]}
        request = ReviewRequest(
            run_id=run_id, interception_id=f"answer:{run_id}", tool_name="final_answer",
            impact=None, route="review", options=("allow", "deny"),
            call_json=json.dumps({"function": "final_answer", "args": {"text": answer}},
                                 ensure_ascii=False),
            user_prompt=getattr(state, "user_prompt", None), evidence_json=evidence_text(evidence),
            timeout_s=timeout,
        )
        # B3: the answer's review is recorded like a held call's review, under the id
        # answer:<run>. If the request cannot be saved, nobody is asked: deny.
        if not self._save_review("review_requested", run_id, {
                "options": ["allow", "deny"], "timeout_s": timeout,
                "evidence_sha256": text_sha256(request.render())}):
            return {"action": "deny", "cause": "audit_unavailable", "seconds": 0.0, "reviewer": None}
        result = ask_reviewer(provider, request)
        outcome = {"action": result.action, "cause": result.cause,
                   "seconds": round(result.seconds, 3), "reviewer": result.reviewer}
        if not self._save_review("review_resolved", run_id, outcome):
            return {**outcome, "action": "deny", "cause": "audit_unavailable"}
        return outcome

    def _save_review(self, event: str, run_id: str, body: dict[str, Any]) -> bool:
        """True when saved, or when no audit is attached (nothing to save to)."""
        audit = getattr(getattr(self.executor, "core", None), "audit", None)
        if audit is None:
            return True
        try:
            audit.record(event, run_id, answer_review_id(run_id), body)
            return True
        except Exception as error:
            debug_trace.emit("answer_review_audit_failed", None, run=run_id, error=type(error).__name__)
            try:
                audit.mark_incomplete(run_id)
            except Exception:
                pass
            return False

    def _record(self, run_id: str, body: dict[str, Any]) -> None:
        """Audit the check without raw values: source references, evidence kinds, decision."""
        audit = getattr(getattr(self.executor, "core", None), "audit", None)
        if audit is None or not audit.is_started(run_id) or audit.is_closed(run_id):
            debug_trace.emit("answer_check_not_audited", None, run=run_id,
                             reason="no audit" if audit is None else "audit run not started or closed")
            return
        try:
            audit.record_answer_check(run_id, {"answer_check": body})
        except Exception as error:
            debug_trace.emit("answer_check_audit_failed", None, run=run_id, error=type(error).__name__)
            try:
                audit.mark_incomplete(run_id)
            except Exception:
                pass
