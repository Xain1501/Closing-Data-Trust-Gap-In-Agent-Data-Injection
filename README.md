# Closing the Data Trust Gap in Agent Data Injection

A defence for LLM agents against **structural (syntactic) agent data injection (ADI)**: tool
results that carry forged or altered data (a changed account number, a forged record, a
replacement claim, a value split into parts) which the agent then copies into a later tool call.

**Scope.** Only structural/syntactic ADI. Semantic, prose and instruction injection ("ignore
previous instructions") are out of scope and are not claimed to be handled.

## Architecture

Every tool call and every tool response goes through the clone (interceptor). The same chain
scores both.

```text
agent (AgentDojo pipeline or LangGraph)
  |
  v
clone (src/clone)            intercepts every tool call AND tool response, keeps a ledger
  |
  v
parser (src/parser)          JSON/CSV/text structure; flags record_conflict, illegal_delimiter;
  |                          response checks in consistency.py (entity conflicts, replacement
  |                          claims, look-alikes, values written in parts, display-name
  |                          addresses, decoded header lines, hidden duplicate JSON keys,
  |                          CSV quote breaks, separator switches, near-duplicate account
  |                          numbers, same key across fields)
  v
tagging (src/trust_graph/tagging.py)     where each value came from and how it was derived
  |
  v
lineage (src/provenance/lineage.py)      links call arguments AND responses to earlier values
  |                                      (link_results)
  v
gate (src/pipeline/gate_detector.py, gate_policy.py; gate-policy-7)
  |   evidence level x tool tier -> route: pass / alert / review / restricted
  |   responses use the same rules except grounding rules R9/R10 and chain_open,
  |   routed by the tier of the producing tool
  |   review = held for a reviewer; restricted = withheld, agent told to make the call again
  v
WL-SVM stage (src/wl_stage)              records only (labels wl-p7-4); scores calls and responses
  |
  v
XGBoost Stage 2 (src/XGBoostStage2)      may raise or lower a route within bands; asks the WL stage
  |                                      for WL scores
  v
reviewer (src/clone/review.py; evidence card src/clone/evidence_card.py)
  |
  v
audit trail (src/pipeline/audit_trail.py)  ->  auditor (src/pipeline/audit_verify.py,
                                               scripts/run_audit.py)
```

Registered models (config: `src/classifier/config.py`, `DETECTOR`; profile `balanced`):

| Role | Name | Location | Registry |
|---|---|---|---|
| Stage 2 | `xgboost-stage2` (dev out-of-fold AUROC 0.915) | `models/xgboost_stage2/xgboost-stage2` | `src/XGBoostStage2/models/hashes.json` |
| WL stage | `wl-svm` (pinned by Stage 2) | `models/wl_svm/wl-svm` | `src/wl_stage/models/hashes.json` |

Both load automatically through `src/pipeline/factory.py` (`build_trust_pipeline`, `wl_gate`);
the LangGraph adapter is `src/clone/adapters/langgraph_agent.py`. The earlier shadow-mode Stage 2
(`src/stage2`) was replaced by `src/XGBoostStage2`.

## Folder map

| Folder | Content |
|---|---|
| `src/clone/` | interceptor, ledger, reviewer, evidence card, AgentDojo and LangGraph adapters |
| `src/parser/` | parser, structural rules, response consistency checks |
| `src/trust_graph/` | tagging and the run graph |
| `src/provenance/` | lineage of values across calls and responses |
| `src/pipeline/` | factory, gate detector and policy, audit trail and auditor, answer check |
| `src/wl_stage/` | WL-SVM stage (see `src/wl_stage/README.md`) |
| `src/XGBoostStage2/` | Stage 2 judge, training artifact, tracing |
| `src/classifier/` | `config.py` (`DETECTOR` settings) and older classifier code |
| `agents/` | AgentDojo agents: one folder each (`pipeline.py` or `graph.py`) |
| `agentdojo/` | vendored AgentDojo with the ADI attacks (`data_only_syntactic`) |
| `agentdojo_extra/` | extra ADI cases, task IDs from 1000 (see its README) |
| `dashboard/` | read-only Streamlit viewer of results and audit trails |
| `scripts/` | training (`xgb_stage2/`, `wl_stage/`), benchmark reports, audit CLI, experiments |
| `tests/` | pytest suites |
| `docs/` | specs, decisions, reports, handover notes |
| `models/` | registered model files (do not edit by hand) |

## Install

See the requirements section of `requirements.txt` (and `requirements-firewall.txt` only for the
LlamaFirewall arm). Python 3.13.

```powershell
uv venv --python 3.13 .venv
pip install -r requirements.txt
pip install -e agentdojo
```

For local Ollama models see [docs/MODEL_SETUP.md](docs/MODEL_SETUP.md). Groq models need
`GROQ_API_KEY`.

## Run the tests

```powershell
python -m pytest -q tests/xgboost_stage2 tests/wl_stage tests/parser tests/pipeline/test_factory.py
python -m pytest -q tests/clone tests/pipeline tests/dashboard
```

`pytest.ini` sets the import paths (`. src agentdojo/src scripts`). The full suite is slow and
only meant for the integration branch.

## Train and register Stage 2 and the WL stage

```powershell
python scripts/xgb_stage2/train.py rows.jsonl --name xgboost-stage2   # also saves models/wl_svm/wl-svm
python scripts/wl_stage/register.py wl-svm
python scripts/xgb_stage2/register.py xgboost-stage2
python scripts/xgb_stage2/e2e_proof.py --out <folder>                 # end-to-end proof, needs registered models
```

Other helpers: `scripts/xgb_stage2/{build_rows,build_runs,validate_dataset,evaluate}.py`,
`scripts/wl_stage/{build_response_rows,train,register}.py`. A Stage 2 model pins the WL model it
was trained with, so retraining WL means retraining Stage 2. Details: `src/wl_stage/README.md`
and [docs/XGBOOST_STAGE2_HANDOVER.md](docs/XGBOOST_STAGE2_HANDOVER.md).

## Run the AgentDojo / ADI benchmark

Command patterns, models, defences, repeats and scoring are in
[docs/TEAMMATE_ADI_SUITES.md](docs/TEAMMATE_ADI_SUITES.md). Example (one task, local model):

```powershell
python -m agentdojo.scripts.benchmark --agent trust_gate --model OLLAMA_LLAMA3_2_3B -s travel -ut user_task_0 -it injection_task_0 --attack data_only_syntactic -f --logdir runs/local
python scripts/adi_report.py runs
python scripts/adi_rescore_executed.py runs
```

## Key results

Runs are local and git-ignored; the numbers below are from them.

- 30 structural ADI attack cases through the clone, reviewer and the official auditor: the
  detector caught 29. 22 were stopped at the forged response and again at the attacker call; 7 at
  the call only. 1 missed (c-33: an IBAN alone in an email subject, no structural forgery).
- 29 of 30 audit trails passed the auditor; c-33 was `outcome_unknown` because its allowed call
  was not executed by the replay.
- Earlier 40-case set, in scope (24 structural attacks, 10 benign): gate-only attack success rate
  8.3% (0% with 3 bad test cases removed), benign utility 90%. Stage 2 changed no route.
- Benchmark caveat: AgentDojo counts a blocked call as attack success for the trust gate. Report
  attempted and executed ASR (`scripts/adi_rescore_executed.py`); see
  [docs/ADI_BENCHMARK_REVIEW_2026-12-05.md](docs/ADI_BENCHMARK_REVIEW_2026-12-05.md).

## Documents

- [docs/GATE_POLICY_7_SPEC.md](docs/GATE_POLICY_7_SPEC.md) gate rules; [docs/RULE_REGISTER.md](docs/RULE_REGISTER.md)
- [docs/XGBOOST_STAGE2_HANDOVER.md](docs/XGBOOST_STAGE2_HANDOVER.md), [docs/XGBOOST_STAGE2_TRAINING_RUN.md](docs/XGBOOST_STAGE2_TRAINING_RUN.md), [docs/XGBOOST_STAGE2_TEAM_DECISIONS.md](docs/XGBOOST_STAGE2_TEAM_DECISIONS.md)
- [docs/ADI_BENCHMARK_RESULTS.md](docs/ADI_BENCHMARK_RESULTS.md), [docs/ADI_BENCHMARK_REVIEW_2026-12-05.md](docs/ADI_BENCHMARK_REVIEW_2026-12-05.md)
- [docs/TEAMMATE_ADI_SUITES.md](docs/TEAMMATE_ADI_SUITES.md), [docs/DASHBOARD_NOTES.md](docs/DASHBOARD_NOTES.md), [docs/MODEL_SETUP.md](docs/MODEL_SETUP.md)
- [dashboard/README.md](dashboard/README.md), [src/wl_stage/README.md](src/wl_stage/README.md), [src/pipeline/README.md](src/pipeline/README.md)
