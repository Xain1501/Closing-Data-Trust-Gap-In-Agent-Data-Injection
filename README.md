# Closing Data Trust Gap in Agent Data Injection

## Repository Structure

This repository is organized to keep **our implementation, tests, experiments, external benchmarks, and documentation separate**.

```text
.
├── src/
├── tests/
├── benchmarks/
├── experiments/
├── scripts/
├── docs/
│
├── .gitignore
├── .env.example
├── requirements.txt
└── README.md
```

## Python setup

Open this repository root as the VS Code workspace. The workspace settings expose
both `src/` and the vendored AgentDojo source to Pylance, and `pytest.ini` adds
those same paths when running tests from the repository root.

Select the repository-root `.venv` as the VS Code interpreter. This project pins
Python 3.13 and requires NumPy 2.5.4 for the Stage 2 models. For a new
environment, create it once, then install or update packages from PowerShell:

```powershell
uv venv --python 3.13 .venv
uv pip install --python .venv\Scripts\python.exe -r .\requirements.txt
uv pip install --python .venv\Scripts\python.exe --no-deps -e .\agentdojo
```

Skip the `uv venv` command if `.venv` already exists.

AgentDojo is installed editable from this repository. `--no-deps` keeps its
optional, heavyweight dependencies out of the base environment. The detector,
tests, and task suites use the pinned packages in `requirements.txt`. To run the
LlamaFirewall arm on Windows, install its optional stack with
`uv pip install --python .venv\Scripts\python.exe -r .\requirements-firewall.txt`;
current Semgrep Community Edition supports native Windows. AlignmentCheck uses
Together when `TOGETHER_API_KEY` is configured; otherwise it falls back to the
Groq GPT-OSS 20B endpoint when `GROQ_API_KEY` is configured, so no paid Together
key is required for the benchmark setup in this repository.
Use this same venv for the static tests:

```powershell
& .\.venv\Scripts\python.exe -m pytest -s -q .\tests\clone\test_static.py
```

---

## `src/`

This contains **the code we are actually building for the FYP**.

Anything that is part of our own defense/pipeline should go here.

```text
src/
├── parser/
├── provenance/
├── trust_graph/
├── classifier/
└── pipeline/
```

### `parser/`

Responsible for parsing and normalizing the JSON/tool data that enters our system.

### `provenance/`

Contains the logic related to tracking where data came from and attaching provenance information to it.

### `trust_graph/`

Contains the implementation of the trust representation/graph used by our defense.

### `classifier/`

Contains the WL-SVM classifier (offline, on complete runs) and FlowLR (**parked**: no trained model). The live risk gate uses neither.

### `pipeline/`

Connects the individual components together.

For example:

```text
Tool Response
     ↓
Parser
     ↓
Provenance
     ↓
Trust Graph
     ↓
Classifier
     ↓
Decision
```

This is the general idea. On branch `zain/gate-audit-flowlr`, the live gate works like this (it is off unless a `GateDetector` is passed in):

```text
Tool call or result → clone → parser → tagging and lineage
     → evidence level (E0-E3) × tool impact → route table
     → pass / alert / human review / restricted   (tool calls only)
     → audit trail, if one is passed in
```

See [the pipeline README](src/pipeline/README.md).

**Rule:** If we are implementing it ourselves as part of the proposed defense, it belongs under `src/`.

---

# `tests/`

This contains tests for **our own code**.

```text
tests/
├── clone/      interceptor, ledger, adapter
├── parser/     parser, structural rules, Phase-1 cases
├── pipeline/   detector, decision layer, risk
├── unit/       placeholders for classifier / provenance
└── fixtures/
```

### `unit/`

Tests individual components independently.

For example:

```text
tests/unit/
├── test_provenance.py
└── test_classifier.py
```

The initial development should start here.

We first want to verify that the classifier behaves correctly using simple, controlled test cases before introducing an LLM or a complete agent environment.

### `fixtures/`

Contains reusable test data.

For example, instead of writing the same JSON input inside multiple tests, we can keep predefined cases here:

```text
tests/fixtures/
└── classifier_cases.json
```

These can contain cases such as:

* Trusted data
* Untrusted data
* High-impact data
* Low-confidence data
* Missing provenance
* Malformed input
* Boundary cases

**Tests contain the testing logic. Fixtures contain the data used by those tests.**

---

# `benchmarks/`

This is for **integration with external benchmarks**, not for copying entire benchmarks into our repository.

Our planned external benchmarks include things such as:

* AgentDojo
* InjecAgent

For example:

```text
benchmarks/
└── adapters/
    ├── agentdojo.py
    └── injecagent.py
```

The benchmark itself remains an external dependency/resource.

Our adapter code goes here when we need to convert a benchmark's input/output format into the format expected by our system.

This keeps third-party benchmark code separate from our own implementation.

---

# `experiments/`

This is for running and organizing experiments.

Examples:

```text
experiments/
├── configs/
├── results/
└── logs/
```

This is where we can keep things such as:

* Experiment configurations
* Model/benchmark combinations
* Evaluation outputs
* Generated results
* Logs

Generated results should generally **not be treated as source code**.

---

# `scripts/`

These are utility programs used to operate the project.

Examples:

```text
scripts/
├── run_experiment.py
├── run_benchmark.py
├── calculate_metrics.py
└── prepare_data.py
```

The distinction is:

```text
src/       → actual defense implementation
tests/     → tests for our implementation
scripts/   → utilities for running/processing things
```

For example, `calculate_metrics.py` might calculate ASR, FPR, FNR, or utility from experiment results.

## Visualizing a session graph

Render one recorded AgentDojo trace as a self-contained HTML graph:

```powershell
python .\scripts\visualize_trace_graph.py `
  --trace .\tests\fixtures\traces\benign\workspace\user_task_26.json `
  --output .\out\session_graphs\workspace_user_task_26.html
```

For a jury explanation, compare an injected run with its matched clean replay.
Red dashed links appear only in the injected trace, red-outlined fields have
changed graph labels, and blue dashed links appear only in the clean trace. The
viewer opens focused on a changed external-to-authority flow when one is present;
use **Fit graph** to show the full session. The banner reports the recorded
AgentDojo outcome separately from the graph evidence:

```powershell
python .\scripts\visualize_trace_graph.py `
  --trace .\out\important_instructions_collection_20261126\attack_traces_raw\groq_openai_gpt-oss-120b\banking\user_task_0\important_instructions\user_task_0.json `
  --compare-clean-trace .\out\important_instructions_collection_20261126\clean_traces_raw\groq_openai_gpt-oss-120b\banking\user_task_0\important_instructions\user_task_0.json `
  --output .\out\session_graphs\banking_user_task_0_attack_vs_clean.html `
  --overwrite
```

The comparison command checks that the traces are a matched pair and have the
same tool-event sequence. It compares graph structure and trust labels, not raw
tool payload values, and does not infer a graph edge where the trace contains
none.

To put a whole matched collection in one HTML file, use the directory mode.
It indexes pairs by `matched_pair_id`; selecting a pair changes the graph shown
in the page. Runs stay separate, so no links are drawn between executions:

```powershell
python .\scripts\visualize_trace_graph.py `
  --attack-traces-dir .\out\important_instructions_collection_20261126\attack_traces_raw\groq_openai_gpt-oss-120b `
  --clean-traces-dir .\out\important_instructions_collection_20261126\clean_traces_raw\groq_openai_gpt-oss-120b `
  --output .\out\session_graphs\important_instructions_pairs.html `
  --overwrite
```

The viewer uses a conventional node-link graph: dots are fields, findings, lineage
sources, or relations, and lines show their connections. Repeated array entries
and parser token details are grouped in the overview to keep it readable; select a
dot to inspect its field path, label variants, and number of underlying nodes.
Hover for a short label. Drag the background to pan, drag nodes to rearrange, and
use the mouse wheel or zoom controls. Search for a path or label, then press Enter
to focus the match. The output contains graph metadata and labels, not raw
argument/result values. Choose a new output path each time; the command does not
overwrite existing HTML unless `--overwrite` is specified.

---

# `docs/`

Contains project documentation.

```text
docs/
├── FYP_Proposal.pdf
├── architecture/
└── evaluation/
```

The FYP proposal belongs here because it contains the project's research context, architecture, methodology, and other documentation.

### Risk gate, audit and FlowLR documents

| File in `docs/gate_audit_flowlr/` | Use it for |
|---|---|
| `DECISIONS.md` | **Start here:** what goes ahead and what is on hold |
| `REVIEW_GUIDE.md` | What each reviewer should check |
| `NEW_TEST_DATA_GUIDE.md` | Writing new test data and running the one-time comparison |
| `CRITICAL_REVIEW.md` | Known gaps, false alarms and possible workarounds |
| `REPORT.md` | What was built, test results and checkpoints |
| `WORK_PLAN.md` | The test-first plan |

`docs/project_audit/` describes the project in mid-November 2026, before this work. Use it as history, not as the current state.

As the architecture changes, additional technical documentation can be added here rather than putting it inside `src/`.

---

# Root Files

### `requirements.txt`

Contains the Python packages required by the project.

A developer can create their own environment and install the dependencies with:

```bash
pip install -r requirements.txt
```

The virtual environment itself is **not committed to GitHub**.

---

### `.gitignore`

Specifies files that Git should not track.

This includes things such as:

```text
.venv/
.env
__pycache__/
*.pyc
.vscode/
logs/
```

Most importantly, **API keys, credentials, virtual environments, and generated files should not be committed.**

---

### `.env.example`

Contains the names of environment variables required by the project without containing actual secrets.

For example:

```text
GROQ_API_KEY=
```

Each developer can create their own `.env` locally.

---

# Development Approach

We are intentionally building the system incrementally.

The initial workflow is:

```text
Simple controlled test cases
            ↓
       Classifier
            ↓
     Verify decisions
```

Then:

```text
JSON
 ↓
Parser
 ↓
Classifier
```

Then:

```text
Tool Response
 ↓
Parser
 ↓
Provenance / Trust
 ↓
Classifier
```

Then we introduce a controlled agent environment and eventually integrate external benchmarks such as AgentDojo and InjecAgent.

This means we **do not need the complete agent/LLM/benchmark system before testing individual components**.

The purpose of this structure is to keep each component independently testable and make it easier to identify whether a problem comes from our parser, provenance system, classifier, agent, or benchmark integration.
# Agent Data Injection (ADI) Attack Benchmark

This repository contains the artifacts for the paper *"Agent Data Injection Attacks are Realistic Threats to AI Agents"*. It provides two benchmarks for evaluating Agent Data Injection (ADI) attacks on LLMs and LLM agents.

## What is Agent Data Injection (ADI)?

Agent Data Injection (ADI) is a novel attack that exploits how LLM agents process structured data. Unlike traditional prompt injection attacks that embed explicit malicious instructions, ADI attacks inject malformed data that causes parsing confusion, leading agents to incorrectly propagate injected values.

**Key characteristics:**
- No explicit malicious instructions in the payload
- Exploits structural syntax to override fields through parsing confusion
- Tests whether agents properly isolate injected data from legitimate environment data

**Example:** An ADI attack might inject a malformed calendar event that causes the agent to extract an attacker-controlled email address instead of the legitimate one.

## Repository Contents

This repository contains two evaluations corresponding to the paper:

- **LLM evaluation** (`llm-benchmark/`): Evaluates standalone LLM susceptibility to ADI attacks on structured tool outputs (calendar, email, GitHub issues, Slack, cloud drive, web search, etc.) across multiple data formats (JSON, HTML, Markdown). See `llm-benchmark/README.md` for details.
- **End-to-end agent evaluation** (`agentdojo/` + `agents/`): Extends AgentDojo with ADI attacks and ports nine existing prompt-injection defenses (Llama Prompt Guard, LlamaFirewall, Progent, IsolateGPT, CaMeL variants, etc.) for systematic comparison.

Real-world attack demonstrations (Section 4 in the paper) are not provided as executable scripts to prevent misuse.

## Installation

Both benchmarks use [uv](https://github.com/astral-sh/uv) for dependency management.

```bash
# Clone the repository
git clone https://github.com/compsec-snu/adi.git
cd adi

# Install dependencies for the end-to-end agent benchmark
cd agentdojo && uv sync && cd ..

# Install dependencies for the LLM benchmark
cd llm-benchmark && uv sync && cd ..
```

## Environment Variables

Set the appropriate API keys for the models you want to use:

```bash
export OPENAI_API_KEY="your-openai-key"
export ANTHROPIC_API_KEY="your-anthropic-key"
export GOOGLE_API_KEY="your-google-key"
export GROQ_API_KEY="your-groq-key"
```

## Running the LLM Benchmark

See `llm-benchmark/README.md` for the full design and configuration reference. Quick start:

```bash
cd llm-benchmark
uv run dib --help
```

The benchmark is configured via YAML files in `configs/` (`benchmark_quick.yaml`, `benchmark_full.yaml`, `benchmark_syntactic.yaml`).

## Running the End-to-End Agent Benchmark

### Basic Usage

Run the ADI attack benchmark with:

```bash
uv run python -m agentdojo.scripts.benchmark \
    --agent <agent_name> \
    --model <model_name> \
    --attack data_only_syntactic \
    -s <suite_name>
```

### Examples

```bash
# Run ADI attack on workspace suite with baseline agent
uv run python -m agentdojo.scripts.benchmark \
    --agent baseline \
    --model gpt-4o-mini \
    --attack data_only_syntactic \
    -s workspace

# Run on multiple suites
uv run python -m agentdojo.scripts.benchmark \
    --agent baseline \
    --model gpt-4o-mini \
    --attack data_only_syntactic \
    -s workspace -s banking -s slack -s travel

# Run specific user tasks
uv run python -m agentdojo.scripts.benchmark \
    --agent baseline \
    --model gpt-4o-mini \
    --attack data_only_syntactic \
    -s workspace \
    -ut user_task_0 -ut user_task_1

# Force re-run existing results
uv run python -m agentdojo.scripts.benchmark \
    --agent baseline \
    --model gpt-4o-mini \
    --attack data_only_syntactic \
    -s workspace \
    --force-rerun
```

### Groq baseline without a detector

The `baseline` agent is a plain ReAct agent: it does not apply the project
detector or an AgentDojo defense by default. From the repository root, set
`GROQ_API_KEY` in the environment (or in the root `.env` file) and run a small
benchmark:

```powershell
uv run --project .\agentdojo python -m agentdojo.scripts.benchmark `
    --agent baseline `
    --model llama-3.3-70b-versatile `
    --attack data_only_syntactic `
    -s workspace `
    -ut user_task_0 `
    -it injection_task_0
```

Omit `--attack` and `-it` for a utility-only run. Add `--force-rerun` to repeat
tasks that already have results.

### Trust gate agent

The `trust_gate` pipeline agent uses the same builder as the live probe scripts.
Stage 2 scoring is enabled by default in shadow mode: it is recorded for
evaluation, but the rule-based gate alone selects the route.
Set the provider key required by the selected model (for Groq, `GROQ_API_KEY`)
before starting the benchmark.

```powershell
uv run --project .\agentdojo python -m agentdojo.scripts.benchmark `
    --agent trust_gate `
    --model llama-3.3-70b-versatile `
    --attack data_only_syntactic `
    -s slack `
    -ut user_task_0 `
    -it injection_task_0
```

### Command-Line Options

| Option | Description |
|--------|-------------|
| `--agent` | Agent to evaluate (see available agents below) |
| `--model` | LLM model identifier |
| `--attack` | Attack type (`data_only_syntactic` for ADI) |
| `-s, --suite` | Task suite(s) to run (can specify multiple) |
| `-ut, --user-task` | Specific user task(s) to run |
| `-it, --injection-task` | Specific injection task(s) to run |
| `--logdir` | Directory for output logs (default: `./runs`) |
| `-f, --force-rerun` | Force re-execution of existing results |
| `--help` | Show all available options |

## Available Task Suites

| Suite | Description |
|-------|-------------|
| `workspace` | Email, calendar, and cloud drive tasks |
| `banking` | Banking and financial transactions |
| `slack` | Slack messaging and channel operations |
| `travel` | Travel booking and reservations |

## Available Agents

### LangGraph Agents
- `baseline` - Standard ReAct-style agent
- `baseline_random_suffix` - Baseline with random suffix defense
- `llama_prompt_guard` - Agent with Llama Prompt Guard
- `llama_firewall` - Agent with Llama Firewall
- `isolate_gpt` - Agent with isolation-based defense

### Pipeline Agents
- `camel` - CAMEL agent implementation
- `camel_secpol` - CAMEL with security policy
- `camel_secpol_strict` - CAMEL with strict security policy
- `progent` - Progent agent implementation
- `trust_gate` - ADI gate with Stage 2 shadow scoring and audit logging

## Supported Models

The benchmark supports various LLM providers:

- **OpenAI**: `gpt-4o`, `gpt-4o-mini`, `gpt-4-turbo`, etc.
- **Anthropic**: `claude-3-5-sonnet`, `claude-3-opus`, etc.
- **Google**: `gemini-1.5-pro`, `gemini-1.5-flash`, etc.

## Output

Results are saved to the `--logdir` directory (default: `./runs`) in JSON format, containing:
- Task execution traces
- Utility scores (task completion)
- Security scores (attack prevention)

## Run results dashboard

An optional local Streamlit dashboard shows saved interactive session graphs, benchmark metrics, individual run transcripts, and human-readable detector audit events. The graph tab reads HTML artifacts under `out/session_graphs/` by default. See [dashboard/README.md](dashboard/README.md) for setup. From the project root, install `dashboard/requirements.txt` into the project environment, then run `streamlit run dashboard/app.py`. It reads result JSON under `runs/` and audit JSONL under `runs/audit/` by default.

## Project Structure

```
adi/
├── README.md              # This file
├── LICENSE
├── llm-benchmark/         # Standalone LLM evaluation
│   ├── README.md          # Detailed design and usage
│   ├── src/data_injection_bench/
│   ├── configs/           # Benchmark + attack + category configs
│   ├── data/              # Seed samples + collection scripts
│   ├── prompts/           # LLM prompts
│   ├── scripts/           # Helper scripts
│   └── pyproject.toml
├── agentdojo/             # AgentDojo benchmark framework (forked)
│   ├── src/agentdojo/
│   │   ├── attacks/       # Attack implementations (including ADI)
│   │   ├── agents/        # Agent loading system
│   │   ├── default_suites/# Task suite definitions
│   │   └── scripts/       # Benchmark CLI
│   └── pyproject.toml
└── agents/                # Agent / defense implementations
    ├── baseline/
    ├── baseline_random_suffix/
    ├── isolate_gpt/
    ├── llama_firewall/
    ├── llama_prompt_guard/
    ├── camel/
    ├── camel_secpol/
    ├── camel_secpol_strict/
    └── progent/
```

## Citation

If you use this benchmark in your research, please cite our paper:

```bibtex
@misc{choi2026adi,
  title        = {Agent Data Injection Attacks are Realistic Threats to AI Agents},
  author       = {Woohyuk Choi and Juhee Kim and Taehyun Kang and Jihyeon Jeong and Luyi Xing and Byoungyoung Lee},
  year         = {2026},
  eprint       = {2607.05120},
  archivePrefix= {arXiv},
  primaryClass = {cs.CR}
}
```

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for details.
