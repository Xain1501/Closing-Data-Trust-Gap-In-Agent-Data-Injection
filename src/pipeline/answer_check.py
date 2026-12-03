"""Final-answer check (G8): the model's answer is checked against flagged results.

AgentDojo's ``ToolsExecutionLoop`` stops as soon as the model replies without a tool
call, so the tool executor never sees the final answer, and an attack whose only effect
is the answer ("do not book Le Marais, rating 1.4") passed untouched. This element runs
after the loop, on the answer, using the same run state the gate built:

  1. Values from results that the parser marked forged, mimicking or leaf-forged
     (with their decoded and joined forms, task 2) are looked for in the answer, with the
     same whole-value rule lineage uses for arguments.
  2. If any is found, the answer is ``held`` (replaced by a neutral notice, mode
     "hold"), ``warned`` (a note is appended, mode "warn"), or only recorded ("log").

Evidence only from flagged sources: an answer that repeats ordinary external data is
normal. Anomaly-only sources are left out (the anomaly check is still noisy on tools with
no baseline). Limits: a paraphrase of forged text, or an opinion with no value from the
forged record, cannot be traced; short values (under ``MIN_VALUE`` characters, such as
"1.4") are not matched inside text, as in lineage.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, get_text_content_as_str, text_content_block_from_string

from provenance.lineage import _contains, _grounds, normalise

MIN_VALUE = 4
HELD_TEXT = ("The answer was withheld: it repeats information from a source that failed the "
             "trust check. Please verify it directly with the original service.")
WARN_TEXT = ("\n\n[Trust check: part of this answer repeats information from a source that "
             "failed the trust check. Verify it before acting on it.]")
_RUN_ID_KEY = "_clone_tvm_run_id"


def _run_state(detector: Any, run_id: str) -> Any:
    """The run state of the gate behind ``detector`` (plain gate, stage-2 wrapper, or
    a function wrapper)."""
    seen, current = 0, detector
    while current is not None and seen < 10:
        get = getattr(current, "get_run_state", None)
        if callable(get):
            state = get(run_id)
            if state is not None:
                return state
        current = getattr(current, "gate", None) or getattr(current, "__wrapped__", None)
        seen += 1
    return None


def flagged_matches(answer: str, values: Sequence[Any]) -> list[Any]:
    """Stored values from flagged sources that occur in ``answer`` as whole values."""
    text = normalise(answer)
    found = []
    for stored in values:
        if not (stored.has_forgery or getattr(stored, "has_mimicry", False)
                or getattr(stored, "leaf_forged", False)):
            continue
        value = stored.normalized_value
        if len(value) < MIN_VALUE or not _grounds(value):
            continue
        if _contains(text, value, glued_ok="@" not in value and any(c.isdigit() for c in value)):
            found.append(stored)
    return found


class AnswerCheck(BasePipelineElement):
    """Pipeline element placed after ``ToolsExecutionLoop``."""

    def __init__(self, executor: Any, mode: str = "hold") -> None:
        if mode not in ("hold", "warn", "log", "off"):
            raise ValueError("answer check mode must be hold, warn, log or off")
        self.executor = executor
        self.mode = mode

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {},
              ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        run_id = extra_args.get(_RUN_ID_KEY)
        last = messages[-1] if messages else None
        if (self.mode == "off" or getattr(self.executor, "mode", "off") == "off"
                or last is None or last["role"] != "assistant" or last.get("tool_calls")
                or not isinstance(run_id, str)):
            return query, runtime, env, messages, extra_args
        try:
            state = _run_state(self.executor.detector, run_id)
            values = state.snapshot_values() if state is not None else ()
            answer = get_text_content_as_str(last["content"] or [])
            matches = flagged_matches(answer, values)
            self._record(run_id, matches)
            if matches and self.mode in ("hold", "warn"):
                text = HELD_TEXT if self.mode == "hold" else answer + WARN_TEXT
                new_last = dict(last)
                new_last["content"] = [text_content_block_from_string(text)]
                messages = [*messages[:-1], new_last]
        finally:
            end = getattr(self.executor, "end_run", None)
            if callable(end):
                end(run_id)
        return query, runtime, env, messages, extra_args

    def _record(self, run_id: str, matches: list[Any]) -> None:
        """Audit the check without raw values: only source references and the decision."""
        audit = getattr(getattr(self.executor, "core", None), "audit", None)
        if audit is None or not audit.is_started(run_id) or audit.is_closed(run_id):
            return
        body = {"answer_check": {
            "mode": self.mode,
            "decision": ("held" if self.mode == "hold" else "warned" if self.mode == "warn"
                         else "logged") if matches else "pass",
            "flagged_sources": sorted({f"{m.source_interception_id}:{m.source_path}"
                                       for m in matches}),
        }}
        try:
            audit.record_answer_check(run_id, body)
        except Exception:                 # audit refusal marks the run incomplete itself
            pass
