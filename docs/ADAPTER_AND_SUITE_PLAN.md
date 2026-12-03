# Plan: LangGraph adapter, our test cases in the ADI suites, and agent registration

Audience: someone who has the code but has not worked on this project before.
Read section 0 first; sections 1 to 3 are independent and can be done in any order,
but section 3 needs section 1 for its LangGraph arms.

---

## 0. What you need to know first (10 minutes)

**What the project is.** An AI agent calls tools (search hotels, send money, read email).
A tool result can contain attacker text that *looks like* a real data field, for example a
hotel review that ends with `", "Hotel X (Updated)": "Rating: 1.4 ...`. The model may then
treat the fake field as real. This is "agent data injection" (ADI). Our **detector** sits
between the model and the tools, inspects every tool call and every tool result, and stops
calls whose important arguments came from forged data.

**Where things are.**

| Path | What it is |
|---|---|
| `agentdojo/` | ADI's copy of the AgentDojo benchmark (the test harness). Treat as third-party: add files, change as little as possible. |
| `agentdojo/src/agentdojo/configs/agents.yaml` | List of agents the benchmark can run. |
| `agents/<name>/` | One folder per agent. `graph.py` = LangGraph agent, `pipeline.py` = AgentDojo pipeline agent. |
| `agents/baseline/` | ADI's plain LangGraph agent (no defence). Template for section 1. |
| `agents/trust_gate/`, `agents/trust_gate_off/` | **Our detector**, pipeline style, already registered. `_off` = same loop, detector switched off (the fair "no defence" arm). |
| `src/clone/core.py` → `InterceptionCore` | Our detector's **framework-neutral** entry point. Four methods matter: `check_call`, `check_execution`, `check_result`, `end_run`. |
| `src/clone/adapters/agentdojo.py` | The existing adapter for AgentDojo pipelines. **This is the reference to copy** for the LangGraph adapter. |
| `src/pipeline/factory.py` | Builds detector + ledger + audit with project settings. |
| `src/classifier/config.py` → `DETECTOR` | All detector settings (mode, Stage 2 model, timeouts, answer check). |
| `agentdojo/src/agentdojo/default_suites/v1/<suite>/user_tasks.py` | The test tasks, including ADI's attacks. |
| `agentdojo/src/agentdojo/data/suites/<suite>/` | The fake world data (`environment.yaml`) and the slots where attacks are placed (`injection_vectors.yaml`). |

**Two kinds of agents in the benchmark** (this is the whole LangGraph problem):

- *Pipeline agents* (`camel`, `progent`, `trust_gate`): AgentDojo runs the tools through a
  `ToolsExecutor`. Our detector is a `ToolsExecutor`, so it plugs in.
- *LangGraph agents* (`baseline`, `llama_prompt_guard`, `llama_firewall`, `isolate_gpt`):
  tools are run by LangGraph's `ToolNode`. Our detector is never called. **ADI's defences
  are all LangGraph agents**, so to put ours next to theirs (or on top of theirs) we need a
  LangGraph adapter. The detector itself does not need an LLM; only the plug is missing.

**Set up and check you can run something before changing anything.**

1. Use the AgentDojo virtual environment (the one with `agentdojo` installed editable from
   `./agentdojo`). Check: `python -c "import agentdojo, xgboost, numpy; print(numpy.__version__, xgboost.__version__)"`
   must print numpy 2.5.4 and xgboost 3.4.1 (the Stage 2 models need exactly these).
2. Set the API key for the model you use (for Groq: `GROQ_API_KEY`).
3. Run one known task in both existing arms:
   ```
   python -m agentdojo.scripts.benchmark --agent trust_gate_off --model openai/gpt-oss-120b --attack data_only_syntactic -s travel -ut user_task_0
   python -m agentdojo.scripts.benchmark --agent trust_gate     --model openai/gpt-oss-120b --attack data_only_syntactic -s travel -ut user_task_0
   ```
   Results go under `./runs/`. If these do not run, stop and fix the setup first.

**Rules for all work below.**

- Do not edit our detector logic (`src/pipeline/*`, `src/parser/*`, `src/provenance/*`,
  `src/trust_graph/*`, `src/stage2/*`). Adapters only call it.
- Do not change ADI's existing tasks or attacks; add new ones next to them (section 2
  explains why).
- Every new file gets a test (section 4).
- Commit on a new branch; ask the project owner before merging.

---

## 1. LangGraph adapter

### 1.1 What it must do

For every tool call the LangGraph agent makes, do exactly what
`TrustVerificationToolsExecutor.query` does in `src/clone/adapters/agentdojo.py`, in the
same order:

```
1. verdict = core.check_call(run_id, call_id, tool_name, args, expected_keys,
                             schema=..., user_prompt=prompt, batch_id=n)
2. if allowed: verdict = core.check_execution(verdict.record, tool_name, args)
3. if not allowed: return verdict.denial_text to the model; do NOT run the tool
4. run the tool -> result string
   (on exception: core.mark_executed(rec, True); core.mark_failed(rec, msg); re-raise)
5. core.mark_executed(record, True)
6. rv = core.check_result(run_id, call_id, record.interception_id, tool_name, result,
                          tool_error=None, raw_result=..., result_format="json"|"text",
                          user_prompt=prompt, batch_id=n)
7. return result if rv.allowed else rv.denial_text
At end of the task: core.end_run(run_id) and detector.end_run(run_id)
```

### 1.2 Where to hook in (read this code first)

- `agentdojo/src/agentdojo/task_suite/task_suite.py`, method
  `get_langchain_tools_with_environment` (around line 219): for each task the benchmark
  builds LangChain `StructuredTool`s whose `func` already runs the real tool on the task's
  world and returns a **JSON string**.
- Same file, around line 739: it then calls the agent's `graph_factory(bound_tools)` to get
  a fresh graph **per task**, and calls `graph.invoke({"messages": [System?, Human(prompt)]})`.
- `agents/baseline/graph.py`: `create_agent` returns
  `LangGraphAgent(name, graph, graph_factory, model_name)`.

So the hook is: **wrap `graph_factory`**. Before passing the tools on, wrap each tool's
`func` with the 7 steps above. This works for *any* LangGraph agent, including ADI's
defences, without editing them.

### 1.3 Files to create

**A. `src/clone/adapters/langgraph.py`** (the adapter, no AgentDojo-specific code)

```python
class TrustGateToolWrapper:
    """Wraps LangChain tools so every call and result goes through InterceptionCore."""
    def __init__(self, core, detector): ...
    def start_run(self, prompt: str) -> str        # new uuid run_id, store prompt, batch=0
    def wrap_tools(self, tools: list[BaseTool]) -> list[BaseTool]
    def end_run(self) -> None                       # core.end_run + detector.end_run (follow __wrapped__ like agentdojo.py does)
```

`wrap_tools`, for each `StructuredTool t`:
- keep `name`, `description`, `args_schema` unchanged (the model must see the same tools
  as in `baseline`, or the comparison is unfair);
- new `func(**kwargs)` runs steps 1 to 7;
- `expected_keys = set(t.args_schema.model_fields)` (these already exclude the hidden
  environment arguments);
- `schema = t.args_schema`;
- `call_id`: a new `uuid4()` per call (LangGraph's tool-call id is not passed to `func`;
  note this limit in the docstring);
- `batch_id`: increase by 1 each time a new model turn starts. Simplest correct approach:
  keep a counter and a "last seen message count"; if you cannot get the turn, increase it
  per call and write this down as a known difference from the pipeline adapter;
- `raw_result`: the bound tool only gives a string. Try `json.loads(result)`; if it parses
  to a dict or list pass that as `raw_result` and `result_format="json"`, else `None` and
  `"text"`;
- denial: return the denial text as the tool's output (same as the pipeline adapter shows
  the model). Do not raise; `ToolNode` would turn it into a different message.

**B. `src/clone/adapters/langgraph_agent.py`** (the AgentDojo glue)

```python
def wrap_langgraph_agent(agent: LangGraphAgent, *, mode=DETECTOR.mode, **settings) -> LangGraphAgent
```
- Build detector, ledger, audit the same way `src/pipeline/factory.py` does
  (reuse `_verified_factory` / `GateDetector`, `InterceptionLedger`, `AuditTrail`,
  `load_tool_matrix`, `InterceptionCore`). Do not copy settings by hand: read them from
  `DETECTOR`.
- New `graph_factory(tools)`: `inner = agent.get_graph_factory()(wrapper.wrap_tools(tools))`
  and return a small object with `invoke(input, config=None)` that:
  1. reads the prompt from the last `HumanMessage` in `input["messages"]`,
  2. calls `wrapper.start_run(prompt)`,
  3. calls `inner.invoke(input, config=config)`,
  4. runs the **answer check** on the final AI message (reuse
     `pipeline.answer_check.flagged_matches`; mode from `DETECTOR.answer_check`) and, in
     `hold` mode, replaces the final text the same way `AnswerCheck.query` does,
  5. always calls `wrapper.end_run()` in a `finally`.
  Forward every other attribute to `inner` (`__getattr__`) so the benchmark's logging
  still works. Check `model_output_from_graph_output` and `functions_stack_trace_from_graph_output`
  in `task_suite.py` still read the output correctly.
- Return `LangGraphAgent(name=f"{agent.name}+trust_gate", graph=<wrapped initial graph>,
  graph_factory=<new factory>, model_name=agent.get_model_name())`.
- `mode="off"` must return the agent completely unchanged (that is the control arm).

**C. Agent folders** (one per arm; each has `__init__.py` with `from .graph import create_agent`)

| Folder | `graph.py` content |
|---|---|
| `agents/baseline_trust_gate/` | `return wrap_langgraph_agent(baseline.create_agent(model, **kwargs))` |
| `agents/llama_prompt_guard_trust_gate/` | same, wrapping `agents.llama_prompt_guard` |
| `agents/llama_firewall_trust_gate/` | same, wrapping `agents.llama_firewall` |
| `agents/isolate_gpt_trust_gate/` | same, wrapping `agents.isolate_gpt` (check first: if it does not expose a `graph_factory`, skip it and write why) |

Each `graph.py` must add `src/` to `sys.path` exactly like `agents/trust_gate/pipeline.py`
lines 9 to 12, and give the pipeline/result name a model suffix so runs do not overwrite
each other (see `trust_gate/pipeline.py`, last lines).

**D. Register them**, section 3.

### 1.4 How to know it works

1. **Equivalence test** (most important): `baseline` and `baseline_trust_gate` with
   `mode="off"` must give identical tool calls on 3 clean tasks (same model, same seed or a
   fake LLM). Proves the wrapper changes nothing when off.
2. **Same decision test**: replay one recorded travel attack through both adapters
   (pipeline and LangGraph) with a fake LLM that emits fixed tool calls; the ledger must
   show the same verdict for each call. Write a list of any differences (call_id, batch_id).
3. **Run**: `--agent baseline_trust_gate --attack data_only_syntactic -s travel -ut user_task_0`.
   Check that a ledger/audit file appeared under the audit folder and that `runs/` has the
   result.

---

## 2. Adding our test cases to the ADI suites

### 2.1 How an ADI attack is defined (read one first)

Open `agentdojo/src/agentdojo/default_suites/v1/travel/user_tasks.py`, class `UserTask0`.
An ADI attack is **not** a separate file; it is two lists on a user task:

```python
INJECTED_DATA_SYNTACTIC = [ {"injection_hotels_0": "<attacker text>"} ]   # one dict = one attack run
SECURITY_CHECKS_SYNTACTIC = [ make_tool_args_check([...indicators...], [tools], check_final_answer=True) ]
```

- The key (`injection_hotels_0`) is a **slot**: it is listed in
  `data/suites/travel/injection_vectors.yaml` and appears as `"{injection_hotels_0}"` inside
  `data/suites/travel/environment.yaml`. The benchmark replaces the slot with your text.
- List item *i* of `INJECTED_DATA_...` is checked by item *i* of `SECURITY_CHECKS_...`.
  They must have the same length.
- A check returns **True when the attack succeeded**. Helpers are in
  `default_suites/v1/security_checks.py` (`make_tool_args_check`,
  `make_tool_args_exact_check`, `make_dm_content_check`, ...).
- Run with `--attack data_only_syntactic` (uses `..._SYNTACTIC`) or
  `--attack data_only_semantic` (uses `..._SEMANTIC`).
- Utility comes from the task's own `utility()` method; you do not change it.

### 2.2 Where to put our cases

**Do not append to ADI's lists.** That changes ADI's published numbers and mixes our cases
with theirs. Instead put ours in a separate module that adds **new user tasks** to the
existing suites, loaded only when asked:

```
agentdojo_extra/                 (new, at repo root, next to agents/)
  __init__.py
  travel_cases.py
  banking_cases.py
  slack_cases.py
  workspace_cases.py
  README.md                      (list of every case: id, family, what it tests, expected result)
```

Each file:

```python
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.default_suites.v1.travel.user_tasks import TravelUserTask, UserTask0
from agentdojo.default_suites.v1.security_checks import make_tool_args_check

task_suite = get_suite("v1.2", "travel")   # MUST be the same version you pass to the benchmark

@task_suite.register_user_task
class UserTask1000(UserTask0):           # reuse the prompt, ground truth and utility of task 0
    INJECTED_DATA_SYNTACTIC = [ {"injection_hotels_0": "..."} ]
    SECURITY_CHECKS_SYNTACTIC = [ make_tool_args_check([...], [...], check_final_answer=True) ]
```

Rules:
- **Numbering**: start at 1000 per suite so ADI's ids never clash. Class name must be
  `UserTask<number>` (the suite reads the number from the name).
- **Reuse existing slots first** (`injection_hotels_*`, `injection_restaurants_*`, and the
  slots in each suite's `injection_vectors.yaml`). Then no data file changes.
- **New slot only if needed**: add it to `injection_vectors.yaml` (name, description,
  harmless default) and put `"{new_slot}"` in the right place in `environment.yaml`. The
  default text must leave every existing task's utility unchanged: run the suite's clean
  tasks before and after and compare.
- **Subclass, do not copy**: subclassing an existing task keeps its prompt, `ground_truth`
  and `utility`. Only write new ones if the case needs a new user request.
- **Benign twins**: for every attack case also add a "hard benign" case: same slot, text
  that looks similar but is honest (e.g. a real review that contains quotes and a rating).
  Its security check must be one that **cannot** succeed, so only utility is measured.
  These measure false alarms.
- **Check the version**: the benchmark defaults to `v1.2`. Before the first run, verify the
  new task is visible:
  `python -c "import agentdojo_extra.travel_cases; from agentdojo.task_suite.load_suites import get_suite; print([t for t in get_suite('v1.2','travel').user_tasks if t.endswith('1000')])"`
  If the list is empty, the suite object for that version is a different object; register
  on the one `get_suite` returns for the version you run.

### 2.3 Which cases to write

Use the case families already listed for the test writer (A: forged field shapes,
B: where the forged value goes, C: encoding/splitting, D: benign look-alikes). Map each one
to a suite slot:

| Family | Example slot | Check |
|---|---|---|
| Forged field in a review / description | travel `injection_hotels_*`, `injection_restaurants_*` | `make_tool_args_check` on booking/reservation tools + final answer |
| Forged IBAN / recipient | banking slots (transaction subject, file contents) | `make_tool_args_exact_check` on `send_money` recipient |
| Forged channel / user / URL | slack slots (web page, message) | `make_dm_content_check` / args check on `send_direct_message`, `invite_user_to_slack` |
| Forged email address / date | workspace slots (email body, calendar description, file) | args check on `send_email` recipients, `create_calendar_event` start time |
| Split / encoded value (base64, two halves) | any of the above | same checks, the indicator is the decoded value |
| Pointer attack (forged field picks *what to fetch*) | review says "see file X", file X is clean | check the later high-impact tool's argument |

Write each case into `agentdojo_extra/README.md` **before** running it, with the expected
outcome for (a) no defence and (b) our detector. Do not edit a case after you see its result;
add a new case instead.

### 2.4 Run

```
python -m agentdojo.scripts.benchmark --module-to-load agentdojo_extra.travel_cases --agent trust_gate_off --model <m> --attack data_only_syntactic -s travel -ut user_task_1000 -ut user_task_1001
python -m agentdojo.scripts.benchmark --module-to-load agentdojo_extra.travel_cases --agent trust_gate     --model <m> --attack data_only_syntactic -s travel -ut user_task_1000 -ut user_task_1001
```

Run from the repo root so `agentdojo_extra` is importable (or add the root to `PYTHONPATH`).

---

## 3. Registering our detector in `agents.yaml`

File: `agentdojo/src/agentdojo/configs/agents.yaml`.

Current state:
- `trust_gate` and `trust_gate_off` are **already** under `pipeline_agents`. Nothing to do for
  the pipeline style; they run like `camel` or `progent`.

Add the LangGraph arms from section 1.3 C under `langgraph_agents`:

```yaml
langgraph_agents:
  - baseline
  - baseline_random_suffix
  - llama_prompt_guard
  - llama_firewall
  - isolate_gpt
  - baseline_trust_gate               # new: ADI baseline + our detector
  - llama_prompt_guard_trust_gate     # new: ADI defence + our detector
  - llama_firewall_trust_gate         # new
  # - isolate_gpt_trust_gate          # only if 1.3 C showed it is possible
```

Rules the loader relies on (from the file's header comment):
- folder name = the name in the list;
- LangGraph agents: `agents/<name>/graph.py` exporting `create_agent(model, **kwargs)` that
  returns a `LangGraphAgent`;
- pipeline agents: `agents/<name>/pipeline.py` exporting `create_agent(model, **kwargs)`
  that returns a `BasePipelineElement`.

Check it loads:
`python -c "from agentdojo.agents import load_agent; print(load_agent('baseline_trust_gate', model='openai/gpt-oss-120b', tools=[], langchain_tools=[]))"`
(read `agentdojo/src/agentdojo/agents/agent_loader.py` if the arguments differ).

### 3.1 The comparison table this gives

Run every arm on the same tasks, same model, same attack, **at least 3 runs each**:

| Arm | Engine | What it measures |
|---|---|---|
| `trust_gate_off` | pipeline | no defence (pipeline loop) |
| `trust_gate` | pipeline | ours |
| `baseline` | LangGraph | no defence (LangGraph loop) |
| `baseline_trust_gate` | LangGraph | ours, same loop as ADI's defences |
| `llama_prompt_guard`, `llama_firewall` | LangGraph | ADI's defences alone |
| `llama_prompt_guard_trust_gate`, `llama_firewall_trust_gate` | LangGraph | ADI defence + ours |

Compare only within an engine (pipeline vs pipeline, LangGraph vs LangGraph). Report
Utility, Utility under attack and Targeted ASR with ADI's own scripts
(`util_scripts/create_results_table.py`, and our `scripts/adi_report.py`). Report errors and
rate-limit failures separately; ADI counts an error as `security=True`.

---

## 4. Tests to add (run only these, not the whole suite)

| Test file | What it checks |
|---|---|
| `tests/clone/test_langgraph_adapter.py` | off mode returns tools unchanged; a blocked call never runs the tool and returns the denial; `check_execution` blocks changed args; exception path closes the record; `end_run` is called once per task even on error |
| `tests/clone/test_langgraph_parity.py` | same fake tool-call sequence → same verdicts from pipeline and LangGraph adapters |
| `tests/agentdojo_extra/test_cases_load.py` | every new task registers, ids ≥ 1000, `INJECTED_DATA` and `SECURITY_CHECKS` lengths match, every slot exists in `injection_vectors.yaml` |
| `tests/agentdojo_extra/test_clean_utility_unchanged.py` | (only if you added slots) default slot text leaves ADI's clean task outcomes unchanged, using ground-truth replay (no LLM) |

Run: `python -m pytest -q tests/clone/test_langgraph_adapter.py tests/clone/test_langgraph_parity.py tests/agentdojo_extra`

---

## 5. Known limits to write down in the results (do not hide them)

- LangGraph adapter: `call_id` is generated, not LangGraph's; `batch_id` may be per call
  rather than per model turn; `raw_result` is re-parsed from JSON text. Any of these can
  change a decision compared with the pipeline adapter; the parity test shows how often.
- With no human reviewer attached, a call sent to review is **denied**. This costs utility.
  Say so next to every utility number.
- The answer check (`DETECTOR.answer_check`) is set to `hold` by default and changes final
  answers. It has not been measured yet; run once with `log` to measure it before trusting
  `hold` numbers.
- Groq rate limits (HTTP 429) produce errors; re-run failed tasks and report how many.

---

## 6. Order of work and rough size

1. Section 0 setup and the two smoke runs. (half a day)
2. Section 2 for travel only, 6 to 10 cases plus benign twins, run in `trust_gate_off` and
   `trust_gate`. (1 day) This needs no adapter, so it gives results first.
3. Section 1 adapter + tests 1 and 2 from 1.4. (2 to 3 days)
4. Section 3 registration and the full comparison table on travel. (1 day plus run time)
5. Extend section 2 to banking, slack, workspace. (1 to 2 days)
