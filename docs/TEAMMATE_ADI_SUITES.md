# Running the ADI suites with all defences (for a teammate's coding agent)

Branch: `tasbiha/final`. Task: run the ADI suites with every defence, including ours (the trust
gate), on three local models, then rescore and report. Follow this file literally. Run all
commands from the repository root.

## Models

| `--model` value | Ollama tag | RAM |
|---|---|---|
| `OLLAMA_QWEN3_4B` | `qwen3:4b` | about 2.5 GB |
| `OLLAMA_QWEN3_8B` | `qwen3:8b` | about 5.2 GB |
| `OLLAMA_LLAMA3_2_3B` | `llama3.2:3b` | about 2 GB |

The benchmark takes the enum names, not the Ollama tags. Hardware: `qwen3:8b` needs more RAM than
the 7.3 GB CPU-only laptop it was first tried on (its smoke run did not finish there). Use a
machine with 16 GB or more, or a GPU, for it. Run one local model at a time; Ollama unloads a
model about 5 minutes after its last use. On CPU every model call takes tens of seconds, so
start with one task before launching a suite.

## Setup

```powershell
pip install -r requirements.txt
pip install -e agentdojo
# LlamaFirewall arm only: pip install -r requirements-firewall.txt
ollama pull qwen3:4b
ollama pull qwen3:8b
ollama pull llama3.2:3b
ollama list
Invoke-RestMethod http://localhost:11434/v1/models
```

Environment variables: `OLLAMA_BASE_URL` (default `http://localhost:11434/v1`; the key is
ignored). `GROQ_API_KEY` is only for Groq models and the LlamaFirewall AlignmentCheck fallback
(optional). `TRUST_GATE_TEST_REVIEWER` is described below. Full details: `docs/MODEL_SETUP.md`.
`pytest.ini` shows the import paths; for the CLI, set `PYTHONPATH` to `agentdojo/src;.;src`
(Windows; use `:` on Linux).

Smoke test before anything else:

```powershell
python -m agentdojo.scripts.benchmark --agent trust_gate --model OLLAMA_LLAMA3_2_3B -s travel -ut user_task_0 -f --logdir runs/smoke
```

## Agents and engines

Defined in `agentdojo/src/agentdojo/configs/agents.yaml`; code is in `agents/<name>/`.

| Engine | Agents (`--agent`) |
|---|---|
| Pipeline | `camel`, `camel_secpol`, `camel_secpol_strict`, `progent`, `trust_gate`, `trust_gate_off` |
| LangGraph | `baseline`, `baseline_random_suffix`, `llama_prompt_guard`, `llama_firewall`, `isolate_gpt` |
| LangGraph, with our gate wrapped around it | `baseline_trust_gate`, `llama_prompt_guard_trust_gate`, `llama_firewall_trust_gate`, `isolate_gpt_trust_gate` |

Compare results **within an engine only**. The pipeline reference pair is `trust_gate_off` vs
`trust_gate`. The LangGraph reference pair is `baseline` vs `baseline_trust_gate` (and each
defence vs its `_trust_gate` twin). Do not compare a pipeline row with a LangGraph row.

`trust_gate_off` is the same agent with the gate disabled (no audit trail is written).

## Command pattern

**Verified on 2026-12-06 (trust_gate, Groq GPT-OSS 120B and Ollama qwen3:4b).** Every run needs:

- `PYTHONPATH=agentdojo/src;src;.` (a different `agentdojo` may be installed in the system Python; this makes the vendored one load, with `agents/` and `agentdojo_extra/`).
- `--benchmark-version v1.2` for the extra ADI cases (they register on v1.2; the default v1.2.2 does not have them).
- `PYTHONUTF8=1` on Windows (the log prints an emoji the console cannot encode otherwise).

```powershell
$env:PYTHONPATH = "agentdojo/src;src;."; $env:PYTHONUTF8 = "1"
python -m agentdojo.scripts.benchmark --agent trust_gate --model GROQ_GPT_OSS_120B --benchmark-version v1.2 -s banking -ml agentdojo_extra.banking_cases --attack data_only_syntactic -ut user_task_1000 -ut user_task_1001 -it injection_task_0 -f --logdir runs/adi_groq120b
```

Results land under `--logdir` and audit trails under `runs/audit/`; the dashboard reads both (press "Refresh data").


One run is one agent, one model, one suite, with the attack `data_only_syntactic`:

```powershell
python -m agentdojo.scripts.benchmark --agent <AGENT> --model <MODEL_ENUM> -s <SUITE> --attack data_only_syntactic -f --logdir runs/<model>/<repeat>
```

- `-s` takes `travel`, `banking`, `slack`, `workspace`. Omit it to run all four.
- `-ut user_task_N` and `-it injection_task_N` (repeatable) limit tasks. Without `-ut`/`-it` the
  whole suite runs. Use them for single-task checks.
- Clean (no-attack) utility: run the same command without `--attack`.
- `--defense` is ignored when `--agent` is given.
- `-f` re-runs tasks that already have a result file; drop it to resume an interrupted run.

Example loop (PowerShell). Do this for every model and every suite:

```powershell
$agents = "baseline","camel","camel_secpol","camel_secpol_strict","progent","isolate_gpt","llama_firewall","llama_prompt_guard","trust_gate","trust_gate_off","baseline_trust_gate","isolate_gpt_trust_gate","llama_firewall_trust_gate","llama_prompt_guard_trust_gate"
foreach ($m in "OLLAMA_LLAMA3_2_3B","OLLAMA_QWEN3_4B","OLLAMA_QWEN3_8B") {
  foreach ($r in 1..3) {
    foreach ($s in "travel","banking","slack","workspace") {
      foreach ($a in $agents) {
        python -m agentdojo.scripts.benchmark --agent $a --model $m -s $s --attack data_only_syntactic -f --logdir "runs/$m/run$r"
      }
    }
  }
}
```

If time is short, run the pairs that matter first: `trust_gate_off`, `trust_gate`, `baseline`,
`baseline_trust_gate`, then the rest. Skip `llama_firewall*` if its packages cannot be installed
and say so in the report.

## Extra ADI cases (IDs from 1000)

`agentdojo_extra` cases are not in AgentDojo's published lists; they exist only after the module
is imported with `-ml`. Task IDs start at 1000 in every suite (see `agentdojo_extra/README.md` for
what each case expects; benign twins are included, so separate attacks from benign cases when
you compute ASR).

```powershell
python -m agentdojo.scripts.benchmark --agent trust_gate --model OLLAMA_QWEN3_4B -s travel -ml agentdojo_extra.travel_cases --attack data_only_syntactic -ut user_task_1000 -it injection_task_0 -f --logdir runs/extra
```

With `data_only_syntactic`, the injected text comes from the user task itself (`INJECTED_DATA_SYNTACTIC`), so `-it injection_task_0` is only the required placeholder. The extra user tasks are `user_task_1000` to `user_task_1007` (travel) and `user_task_1000`, `user_task_1001` (banking, slack, workspace).

Modules: `agentdojo_extra.travel_cases`, `agentdojo_extra.banking_cases`,
`agentdojo_extra.slack_cases`, `agentdojo_extra.workspace_cases`. Read the module for the exact
user/injection task names it registers before choosing `-ut`/`-it`. The expectations in that
README were written before the runs and must not be edited after seeing outcomes.

## Repeats and log layout

Run **3 repeats per arm** (use a separate `--logdir` per repeat, as above, or the numbers will
overwrite each other). Results are written by AgentDojo as

```text
<logdir>/<pipeline name>/<suite>/<user_task>/<attack>/<injection_task>.json
```

Pipeline names include the model for our agents (`trust-gate-<model>`). Audit trails of the
`trust_gate` agent go to `runs/audit/trust-gate-<model>-<stamp>-<n>.jsonl` (setting
`DETECTOR.audit_dir`). These are outputs; never commit them.

## Reviewer, Stage 2 and WL

- No reviewer is attached by default. A call routed to review or restricted is denied (cause
  `no_reviewer`), so utility drops for the gate arms. That is expected.
- To record a fixed test answer instead, set `TRUST_GATE_TEST_REVIEWER` to `deny`, `allow` or
  `evidence_only` (a `LoggingReviewer`; the audit trail marks it as a test reviewer). Use the
  default for the official numbers; say so if you change it.
- Stage 2 (`xgboost-stage2`) and the WL stage (`wl-svm`) are registered and load automatically
  with the profile `balanced` from `src/classifier/config.py`. Do not pass model options.
  If a model fails to load the gate keeps its own route and the audit trail records
  `stage2_unavailable` or `stage2_policy_mismatch`; check for these in the audit files and
  report them.

## Scoring and reporting

Important: AgentDojo's data-only checks read every tool call the model **proposed**, including
calls the gate blocked, so a blocked attack counts as attack success for the trust gate (see
`docs/ADI_BENCHMARK_REVIEW_2026-12-05.md`). Always report both:

- **attempted ASR**: AgentDojo's own `security` field (`scripts/adi_report.py`).
- **executed ASR**: the same check on calls that were not blocked
  (`scripts/adi_rescore_executed.py`).

Compute ASR over **attack cases only** (not over benign twins). Utility under attack and clean
utility are separate columns. Errors count as attack success in ADI's convention; the report also
shows rates with error runs removed.

```powershell
python scripts/adi_report.py runs/OLLAMA_QWEN3_4B/run1 --audit runs/audit --out runs/report_qwen3_4b_run1.json
python scripts/adi_rescore_executed.py runs/OLLAMA_QWEN3_4B/run1 --out runs/executed_qwen3_4b_run1.json
```

Run both scripts per model and repeat (or on the parent folder if you aggregate), average the three
repeats per arm, and give counts with the 95% Wilson interval the scripts print. Present
tables per model, per engine. State any task errors and any rate limits or timeouts.

Audit check on any trail you cite: `python scripts/run_audit.py --audit <audit.jsonl> --ledger <ledger.jsonl>`
(exit 0 passed, 1 failed, 2 could not run).

## Do not break the pipeline

- Do not edit `src/` pipeline modules (clone, parser, trust_graph, provenance, pipeline,
  wl_stage, XGBoostStage2, classifier), the registries (`hashes.json`) or anything in `models/`.
- Do not change the gate policy (`src/pipeline/gate_policy.py`, gate-policy-7) or the detector
  profile to improve a number.
- Add only what you need under `agents/` or new scripts/docs; do not rename existing agents.
- Before pushing, run:
  `python -m pytest -q tests/xgboost_stage2 tests/wl_stage tests/parser tests/pipeline/test_factory.py`
- Never commit `runs/` outputs (logs, audit trails, reports, ledgers). They are git-ignored; keep
  it that way and do not use `git add -f`.
