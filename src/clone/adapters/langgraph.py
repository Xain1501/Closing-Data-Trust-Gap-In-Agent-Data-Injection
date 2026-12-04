"""LangGraph tool adapter for :class:`clone.core.InterceptionCore`.

LangGraph does not pass its ToolCall id into a StructuredTool's ``func``. This
adapter therefore creates its own id for each invocation. Batch ids are also
per tool call because the function hook cannot reliably identify model turns.
"""
from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from clone.core import InterceptionCore


class TrustGateToolWrapper:
    """Wrap environment-bound LangChain tools with pre and post interception."""

    def __init__(self, core: InterceptionCore, detector: Any) -> None:
        self.core = core
        self.detector = detector
        self.run_id: str | None = None
        self.prompt = ""
        self._batch_id = 0

    def start_run(self, prompt: str) -> str:
        self.run_id = str(uuid4())
        self.prompt = prompt
        self._batch_id = 0
        begin = getattr(self.core, "begin_run", None)
        if callable(begin):
            begin(self.run_id)
        return self.run_id

    def wrap_tools(self, tools: list[Any]) -> list[Any]:
        """Return copies with identical schemas and wrapped sync functions."""
        wrapped = []
        for tool in tools:
            if tool.args_schema is None or not hasattr(tool.args_schema, "model_fields"):
                raise TypeError(f"Tool {tool.name!r} must have a Pydantic args_schema")
            original = tool.func
            if original is None:
                raise TypeError(f"Tool {tool.name!r} has no synchronous func")
            schema = tool.args_schema
            expected_keys = set(schema.model_fields)

            def call(*, _original=original, _name=tool.name, _schema=schema,
                     _keys=expected_keys, **kwargs: Any) -> str:
                return self._invoke(_original, _name, _schema, _keys, kwargs)

            wrapped.append(tool.model_copy(update={"func": call}))
        return wrapped

    def _invoke(self, func: Any, name: str, schema: Any, keys: set[str], args: dict[str, Any]) -> str:
        if self.run_id is None:
            raise RuntimeError("start_run must be called before a wrapped tool")
        self._batch_id += 1
        call_id = str(uuid4())
        verdict = self.core.check_call(
            self.run_id, call_id, name, args, keys, schema=schema,
            user_prompt=self.prompt, batch_id=self._batch_id,
        )
        if verdict.allowed and verdict.record is not None:
            verdict = self.core.check_execution(verdict.record, name, args)
        if not verdict.allowed:
            return verdict.denial_text or "Blocked"
        record = verdict.record
        if record is None:
            raise RuntimeError("Allowed tool call did not produce an interception record")
        try:
            result = func(**args)
            if not isinstance(result, str):
                result = str(result)
        except Exception as error:
            self.core.mark_executed(record, True)
            self.core.mark_failed(record, f"{type(error).__name__} while running the tool.")
            raise
        self.core.mark_executed(record, True)
        try:
            raw_result = json.loads(result)
        except (json.JSONDecodeError, TypeError):
            raw_result = None
        is_json = isinstance(raw_result, (dict, list))
        if not is_json:
            # A text result is its own raw value, as in the AgentDojo adapter (which passes the
            # tool's str return). With None the tagging stage saw an empty "$" leaf: no lineage
            # values, no stage 2 source text, so LangGraph runs bypassed both.
            raw_result = raw_result if isinstance(raw_result, str) else result
        result_verdict = self.core.check_result(
            self.run_id, call_id, record.interception_id, name, result,
            tool_error=None, schema=None, raw_result=raw_result,
            result_format="json" if is_json else "text", user_prompt=self.prompt,
            batch_id=self._batch_id,
        )
        return result if result_verdict.allowed else (result_verdict.denial_text or "Blocked")

    def end_run(self, error: str | None = None) -> None:
        run_id, self.run_id = self.run_id, None
        if run_id is None:
            return
        self.core.end_run(run_id, error=error)
        detector = self.detector
        seen = 0
        while detector is not None and seen < 10:
            end = getattr(detector, "end_run", None)
            if callable(end):
                end(run_id)
                break
            detector = getattr(detector, "__wrapped__", None)
            seen += 1
