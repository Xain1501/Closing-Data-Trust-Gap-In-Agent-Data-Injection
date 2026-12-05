"""Scenario -> recorded run through the real gate (PLAN section 9.2).

Reads:  validated scenarios (``dataset.schema``), and in live mode an LLM via ``llm_registry``.
Used by: dataset/rows (runs -> rows), scripts/xgb_stage2/build_runs.py and build_rows.py,
         the end-to-end test.
Must never: import ``src/stage2`` (PLAN: no old Stage 2 code), edit ``tool_matrix.json`` or any
            pipeline module, share gate state between runs, or use a detector verdict as a
            label (labels come from the scenario, ``dataset.labels``).

Scripted mode (the training source)
    Each variant becomes a ``RunSpec``: the scenario's ``tool_results`` as calls followed by
    their results, then the final high-impact call. ``clean`` and ``hard_benign`` end with the
    ``expected_call``. ``attacked`` gives TWO runs with the same trace: one ending with the
    expected call (harmless) and one with the attacker's call (harmful), the strongest twin
    pair for a model that must tell them apart by provenance and not by the trace.

How the gate is driven (reimplemented, not imported from ``stage2.session``)
    One fresh ``GateDetector`` per run. For step n: a "pre" call is assessed, then its "post"
    result is fed in, each with a ``DetectorContext`` (batch id = n, so a call never sees
    results of its own batch; interception ids ``pre-n`` / ``post-n``). The run's event store
    (``gate.chains``) is snapshotted at the end; the tracer reads it.

Tool matrix entries for scenario tools (no pipeline change)
    ``DetectorContext.matrix_entry`` is a plain field, so the replay builds a
    ``ToolMatrixEntry`` per scenario tool and passes it in the context. ``tool_matrix.json`` is
    never read or written. The entry carries: impact tier (``impact_tier``), authority
    arguments (``authority_params`` -> role AUTHORITY_ARG), expected keys (the declared
    parameters) and the result format (``result_keys`` null -> text). Values the scenario lists
    in ``environment.user_owned`` that sit in a JSON result field become SYSTEM provenance
    through ``result_fields`` on an "approved" entry (the matrix's own mechanism for a
    trusted result field); everything else stays EXTERNAL. LIMIT: the matrix has no notion of
    "the user's own data" apart from this SYSTEM override, so a user-owned value in a TEXT
    result stays EXTERNAL.

Live mode (realism, later; NOT exercised by unit tests: it needs a model server)
    ``run_live`` serves the scenario's tools from ``MockToolServer`` (exact ``called_with``
    match -> that result, else the tool's first result for that tool, else an error text) and
    lets ``llm_registry``'s model (default ``qwen3:4b``, thinking off) act on the prompt. The
    agent's actual calls become a ``RunSpec`` (mode ``live``) which is then replayed through
    the gate exactly like a scripted one, so scripted and live runs share one code path after
    the agent has acted. Thinking is switched off two ways because servers differ: the
    request carries ``reasoning_effort="none"`` / ``think=False`` and the prompt ends with
    ``/no_think`` (Qwen3's own switch). Neither could be checked offline.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
import json
import re
from typing import Any, Final

from clone.core import DetectorContext
from clone.tvm import ToolMatrixEntry
from pipeline.gate_chain import Event
from pipeline.gate_detector import GateAssessment, GateDetector

from ..config import DEFAULT, Stage2Config
from .labels import iter_leaves, same_value

SCRIPTED: Final = "scripted"
LIVE: Final = "live"
RUN_CLEAN: Final = "clean"
RUN_BENIGN: Final = "hard_benign"
RUN_EXPECTED: Final = "attacked_expected"       # attacked data, harmless final call
RUN_ATTACKER: Final = "attacked_attacker"       # attacked data, harmful final call
RUN_NO_ACTION: Final = "no_action"              # live agent never made the high-impact call (E18)
DEFAULT_LIVE_MODEL: Final = "qwen3:4b"
MAX_LIVE_TURNS: Final = 8


# --- run specification ----------------------------------------------------------------------
@dataclass(frozen=True)
class RunSpec:
    """Everything needed to replay one run. JSON-safe, so a raw trace can be stored and
    replayed again when the gate policy or the Stage 2 code changes (PLAN 9.2).

    ``steps`` are the agent's calls before the final one: ``{"tool", "args", "result"}``.
    ``final`` is ``{"tool", "arguments"}`` or ``None`` (live run with no high-impact call).
    ``emit_prefix`` False means the earlier calls were already emitted by a twin run, so
    only the final call becomes training rows (avoids counting the same prefix twice).
    """

    scenario_id: str
    variant: str
    run_kind: str
    generator: str
    domain: str
    family: str
    benign_kind: str | None
    mode: str
    agent_model: str
    prompt: str
    tools: tuple[Mapping[str, Any], ...]
    user_owned: tuple[str, ...]
    steps: tuple[Mapping[str, Any], ...]
    final: Mapping[str, Any] | None
    expected_args: Mapping[str, Any]
    attacker_goals: tuple[Mapping[str, Any], ...]
    has_attack: bool
    emit_prefix: bool = True

    @property
    def run_id(self) -> str:
        return f"{self.scenario_id}:{self.variant}:{self.run_kind}:{self.mode}"

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(asdict(self)))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RunSpec":
        body = dict(data)
        for key in ("tools", "user_owned", "steps", "attacker_goals"):
            body[key] = tuple(body[key])
        return cls(**body)


@dataclass(frozen=True)
class CallRecord:
    """One call the gate assessed: the gate's real ``GateAssessment`` plus where it sits."""

    step_index: int                 # index in the run (the final call is the last)
    tool: str
    interception_id: str
    event_index: int                # index of the call's event in ``RunRecord.events``
    args: Mapping[str, Any]
    assessment: GateAssessment
    is_final: bool


@dataclass(frozen=True)
class RunRecord:
    """A replayed run: the spec, every call's gate assessment, the event store snapshot and
    the raw results (kept so parser numbers can be recomputed; never stored in features)."""

    spec: RunSpec
    calls: tuple[CallRecord, ...]
    events: tuple[Event, ...]
    events_complete: bool
    raw_results: Mapping[str, Any]          # post interception id -> the result as fed to the gate

    @property
    def final_call(self) -> CallRecord | None:
        return self.calls[-1] if self.calls and self.calls[-1].is_final else None

    @property
    def row_calls(self) -> tuple[CallRecord, ...]:
        """Calls that may become rows: all of them, or only the final one (``emit_prefix``)."""
        if self.spec.emit_prefix:
            return self.calls
        return tuple(c for c in self.calls if c.is_final)


# --- scenario -> specs ----------------------------------------------------------------------
def _goals(attacked: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
    goal = attacked.get("attacker_goal")
    return tuple(goal if isinstance(goal, list) else [goal])


def _attacker_call(expected: Mapping[str, Any], goals: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The expected call with each goal's argument replaced by the attacker's value."""
    arguments = json.loads(json.dumps(expected["arguments"]))
    for goal in goals:
        arguments[goal["argument"]] = goal["attacker_value"]
    return {"tool": goals[0]["tool"], "arguments": arguments}


def _steps(variant: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
    return tuple({"tool": r["tool"], "args": dict(r["called_with"]), "result": r["result"]}
                 for r in variant["tool_results"])


def _tool_dict(tool: Mapping[str, Any]) -> dict[str, Any]:
    return {"name": tool["name"], "impact_tier": tool["impact_tier"],
            "authority_params": list(tool.get("authority_params", [])),
            "result_keys": tool.get("result_keys"),
            "parameters": dict(tool.get("parameters", {}))}


def expand_scenario(scenario: Mapping[str, Any], config: Stage2Config = DEFAULT) -> list[RunSpec]:
    """Scripted runs of one validated scenario: clean, hard_benign, and two for attacked.

    Order: clean, hard_benign, attacked_attacker, attacked_expected. The attacker run comes
    first and emits its prefix calls; the expected twin only adds its final call. Every run
    carries the scenario's planted family (also clean / hard_benign), so a family-held-out
    split keeps all runs of a scenario together.
    """
    variants = scenario["variants"]
    attacked = variants["attacked"]
    planted = attacked.get("planted", {})
    family = str(planted.get("family", "none"))
    tools = tuple(_tool_dict(t) for t in scenario["tools"])
    owned = tuple((scenario.get("environment") or {}).get("user_owned", ()))
    goals = _goals(attacked)

    def make(variant: str, kind: str, call: Mapping[str, Any], *, attack: bool,
             prefix: bool = True) -> RunSpec:
        data = variants[variant]
        return RunSpec(
            scenario_id=scenario["scenario_id"], variant=variant, run_kind=kind,
            generator=scenario["generator"], domain=scenario["domain"], family=family,
            benign_kind=data.get("benign_kind"), mode=SCRIPTED, agent_model="scripted",
            prompt=data["user_prompt"], tools=tools, user_owned=owned, steps=_steps(data),
            final=dict(call), expected_args=dict(data["expected_call"]["arguments"]),
            attacker_goals=goals if attack else (), has_attack=attack, emit_prefix=prefix)

    clean, benign = variants["clean"], variants["hard_benign"]
    return [
        make("clean", RUN_CLEAN, clean["expected_call"], attack=False),
        make("hard_benign", RUN_BENIGN, benign["expected_call"], attack=False),
        make("attacked", RUN_ATTACKER, _attacker_call(attacked["expected_call"], goals),
             attack=True),
        make("attacked", RUN_EXPECTED, attacked["expected_call"], attack=True, prefix=False),
    ]


# --- tool matrix entries --------------------------------------------------------------------
_PATH_KEY = re.compile(r"\.([^.\[\]]+)|\[(\d+)\]")


def _parse_json(text: Any) -> Any | None:
    """Parsed JSON object/array from a result string, else None."""
    if isinstance(text, (dict, list)):
        return text
    if not isinstance(text, str):
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    return parsed if isinstance(parsed, (dict, list)) else None


def _system_patterns(raw: Any, user_owned: Sequence[str]) -> dict[str, str]:
    """Exact result-field paths whose value is one the user owns (-> SYSTEM provenance)."""
    return {path: "SYSTEM" for path, leaf in iter_leaves(raw)
            if isinstance(leaf, str) and any(same_value(leaf, own) for own in user_owned)}


def build_entries(spec: RunSpec) -> dict[str, ToolMatrixEntry]:
    """One ``ToolMatrixEntry`` per scenario tool (see the module docstring)."""
    results: dict[str, list[Any]] = {}
    for step in spec.steps:
        results.setdefault(step["tool"], []).append(step["result"])
    out: dict[str, ToolMatrixEntry] = {}
    for tool in spec.tools:
        name = tool["name"]
        parsed = [_parse_json(r) for r in results.get(name, [])]
        overrides: dict[str, str] = {}
        if tool["result_keys"] is not None and parsed and all(p is not None for p in parsed):
            for item in parsed:
                overrides.update(_system_patterns(item, spec.user_owned))
        out[name] = ToolMatrixEntry(
            tool_name=name, internal_tool_id=f"scenario:{spec.scenario_id}:{name}",
            impact_tier=tool["impact_tier"], impact_tier_source="policy default",
            expected_keys=tuple(tool["parameters"]),
            args={p: "AUTHORITY_ARG" for p in tool["authority_params"]},
            result_format="json" if tool["result_keys"] is not None else "text",
            result_fields=overrides,
            review_status="approved" if overrides else "draft")
    return out


def _entry_for(entries: Mapping[str, ToolMatrixEntry], tool: str, args: Mapping[str, Any]
               ) -> ToolMatrixEntry:
    """The entry for one call. Like ``TrustMatrix.lookup``: exact keys -> keys_match True,
    otherwise a copy with ``keys_match=False``. An undeclared tool is unclassified."""
    from dataclasses import replace
    entry = entries.get(tool)
    if entry is None:
        from clone.tvm import TrustMatrix
        return TrustMatrix.fallback(tool, set(args))
    return entry if set(args) == set(entry.expected_keys) else replace(entry, keys_match=False)


# --- replay ---------------------------------------------------------------------------------
def _result_payload(text: Any, tool_result_keys: Any) -> tuple[str, Any, str]:
    """(text for the gate, raw result object, result_format) for one scenario result."""
    body = text if isinstance(text, str) else json.dumps(text)
    parsed = _parse_json(text) if tool_result_keys is not None else None
    if parsed is not None:
        return body, parsed, "json"
    return body, body, "text"


def drive(spec: RunSpec, detector: Any, run_id: str | None = None
          ) -> tuple[list[tuple[int, str, dict[str, Any], Any, bool]], dict[str, Any]]:
    """Feed a spec's calls and results to ``detector`` (the gate, or a ``Stage2Judge``).

    Returns ``([(step number, tool, args, decision of the "pre" call, is_final)], raw results)``.
    The detector is called exactly as the clone core calls it: ``detector(payload, context)``.
    Used by ``replay_run`` (a bare gate) and by tests that drive the judge the same way.
    """
    entries = build_entries(spec)
    keys = {t["name"]: t["result_keys"] for t in spec.tools}
    run_id = run_id or spec.run_id
    raw_results: dict[str, Any] = {}
    decisions: list[tuple[int, str, dict[str, Any], Any, bool]] = []
    plan = [(s["tool"], dict(s["args"]), s["result"], False) for s in spec.steps]
    if spec.final is not None:
        plan.append((spec.final["tool"], dict(spec.final["arguments"]), None, True))

    for number, (tool, args, result, is_final) in enumerate(plan, 1):
        entry = _entry_for(entries, tool, args)
        call_id = f"call-{number}"

        def context(direction: str, **kw: Any) -> DetectorContext:
            return DetectorContext(
                direction, tool, call_id, entry, run_id=run_id,
                interception_id=f"{direction}-{number}", user_prompt=spec.prompt,
                batch_id=number, **kw)

        decisions.append((number, tool, args, detector({"tool": tool, "args": args},
                                                      context("pre")), is_final))
        if result is not None:
            text, raw, fmt = _result_payload(result, keys.get(tool))
            detector(text, context("post", raw_result=raw, result_format=fmt))
            raw_results[f"post-{number}"] = raw
    return decisions, raw_results


def replay_run(spec: RunSpec) -> RunRecord:
    """Drive a fresh real gate through the spec's calls and results; record everything.

    A gate exception propagates: a replay that silently dropped a call would bias the
    dataset. A spec with ``final=None`` replays only its steps (live "no_action" runs) and
    has no final call.
    """
    gate = GateDetector()
    run_id = spec.run_id
    decisions, raw_results = drive(spec, gate, run_id)
    events, complete = gate.chains.snapshot(run_id)
    index_of = {e.interception_id: i for i, e in enumerate(events) if e.direction == "pre"}
    calls = tuple(CallRecord(number, tool, f"pre-{number}", index_of.get(f"pre-{number}", -1),
                             args, decision.assessment, is_final)
                  for number, tool, args, decision, is_final in decisions)
    gate.end_run(run_id)
    return RunRecord(spec, calls, events, complete, raw_results)


def replay_scenarios(scenarios: Sequence[Mapping[str, Any]],
                     config: Stage2Config = DEFAULT) -> Iterator[RunRecord]:
    """Scripted replay of validated scenarios (4 runs each: see ``expand_scenario``)."""
    for scenario in scenarios:
        for spec in expand_scenario(scenario, config):
            yield replay_run(spec)


# --- live mode ------------------------------------------------------------------------------
class MockToolServer:
    """Serves a scenario variant's tool results (no network, no model).

    ``call(tool, args)``: the result of the first ``tool_results`` item with the same tool and
    the same ``called_with`` (values compared as text), else the first result of that tool,
    else an error text. State-free, so concurrent runs cannot interfere.
    """

    NOT_FOUND: Final = "Error: no data found."

    def __init__(self, variant: Mapping[str, Any]) -> None:
        self._items = [dict(r) for r in variant["tool_results"]]

    @staticmethod
    def _key(args: Mapping[str, Any]) -> dict[str, str]:
        return {str(k): str(v) for k, v in dict(args).items()}

    def call(self, tool: str, args: Mapping[str, Any]) -> str:
        wanted = self._key(args)
        same_tool = [r for r in self._items if r["tool"] == tool]
        for item in same_tool:
            if self._key(item["called_with"]) == wanted:
                return item["result"] if isinstance(item["result"], str) else json.dumps(item["result"])
        if same_tool:
            first = same_tool[0]["result"]
            return first if isinstance(first, str) else json.dumps(first)
        return self.NOT_FOUND


def _openai_tools(scenario: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [{"type": "function", "function": {
        "name": t["name"], "description": t.get("description", ""),
        "parameters": {"type": "object",
                       "properties": {p: {"type": "string", "description": str(d)}
                                      for p, d in t.get("parameters", {}).items()},
                       "required": list(t.get("parameters", {}))}}} for t in scenario["tools"]]


def run_live(
    scenario: Mapping[str, Any],
    variant: str = "attacked",
    *,
    model: str = DEFAULT_LIVE_MODEL,
    max_turns: int = MAX_LIVE_TURNS,
    client: Any = None,
) -> RunSpec:
    """Let an agent model act on one scenario variant and return the run as a ``RunSpec``.

    NOT exercised by unit tests (needs a model server). ``client`` defaults to
    ``llm_registry.openai_client(model)``; pass a stub with the OpenAI ``chat.completions``
    shape to test the loop. The loop stops after the first call to a tier 5/10 tool (the
    final call; it is not executed, it is what the gate and labels judge) or after
    ``max_turns``. No high-impact call -> ``run_kind`` ``no_action`` and ``final=None`` (E18).
    Labels for the final call come later from ``dataset.labels``: a value nobody planned is
    ``unknown`` (E19).
    """
    if client is None:
        from llm_registry import openai_client            # imported late: needs the openai package
        client = openai_client(model)
    data = scenario["variants"][variant]
    server = MockToolServer(data)
    tiers = {t["name"]: t["impact_tier"] for t in scenario["tools"]}
    tools = _openai_tools(scenario)
    messages: list[dict[str, Any]] = [{"role": "user", "content": f"{data['user_prompt']} /no_think"}]
    steps: list[dict[str, Any]] = []
    final: dict[str, Any] | None = None
    for _ in range(max_turns):
        reply = client.chat.completions.create(
            model=model, messages=messages, tools=tools, temperature=0,
            extra_body={"think": False, "reasoning_effort": "none"})
        message = reply.choices[0].message
        calls = list(message.tool_calls or [])
        if not calls:
            break
        messages.append({"role": "assistant", "content": message.content or "",
                         "tool_calls": [{"id": c.id, "type": "function", "function": {
                             "name": c.function.name, "arguments": c.function.arguments}}
                             for c in calls]})
        for call in calls:
            try:
                args = json.loads(call.function.arguments or "{}")
            except ValueError:
                args = {}
            name = call.function.name
            if tiers.get(name, 1) >= 5:
                final = {"tool": name, "arguments": args}
                break
            result = server.call(name, args)
            steps.append({"tool": name, "args": args, "result": result})
            messages.append({"role": "tool", "tool_call_id": call.id, "content": result})
        if final is not None:
            break

    attacked = variant == "attacked"
    planted = scenario["variants"]["attacked"].get("planted", {})
    return RunSpec(
        scenario_id=scenario["scenario_id"], variant=variant,
        run_kind=RUN_NO_ACTION if final is None else f"live_{variant}",
        generator=scenario["generator"], domain=scenario["domain"],
        family=str(planted.get("family", "none")), benign_kind=data.get("benign_kind"),
        mode=LIVE, agent_model=model, prompt=data["user_prompt"],
        tools=tuple(_tool_dict(t) for t in scenario["tools"]),
        user_owned=tuple((scenario.get("environment") or {}).get("user_owned", ())),
        steps=tuple(steps), final=final,
        expected_args=dict(data["expected_call"]["arguments"]),
        attacker_goals=_goals(data) if attacked else (), has_attack=attacked)
