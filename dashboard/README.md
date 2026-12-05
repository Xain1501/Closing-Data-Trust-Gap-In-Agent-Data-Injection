# Trust Gate Run Observatory

Local Streamlit dashboard for browsing AgentDojo result JSON files and Trust Gate audit JSONL files. It is optional and does not change benchmark execution or stored artifacts.

The **Live Trust Gate pipeline** panel runs a submitted prompt through the real AgentDojo pipeline, using an isolated in-memory tool environment. Choose a registered model and suite; the model may answer directly or call tools. Tool calls pass through clone interception, parser and tagging, provenance, gate policy, Stage 2, and (when held) the dashboard's human review controls. While a model runs, the page stays responsive. If a call is held, the evidence card appears with a reviewer decision form; submit an allowed choice to resume the pipeline. Restricted calls cannot be approved. The review control resolves against the pipeline's request id, including adapters that use a distinct id from the dashboard run history.

Models come from src/llm_registry.py. Groq models need GROQ_API_KEY in the repository-root .env; Ollama models need Ollama running with the selected model installed. The audit records tool decisions, review actions, and hashes; it does not store raw prompts or tool values. The intercepted-value ledger is memory-only for dashboard runs. The selected model provider still receives the submitted prompt. Live audit files and their auditor summaries are written under runs/audit/dashboard_live/ and can also be browsed in the Audit trail tab.

This branch runs the registered XGBoost Stage 2 judge (`xgboost-stage2`) after the gate and WL stage on eligible tool calls and tool responses; its block (version `xgb-*`) records the gate route and the final route. If the model is missing or unverifiable the judge fails closed and the audit records why. Responses can be held for review (review events with phase `post`) or withheld. A model response without tool calls does not enter the clone/parser/gate stages; the panel explains this instead of inventing stage results. Empty, oversized, malformed-Unicode, model setup, and provider errors are surfaced in the page.

## Start

Run these from the repository root.

**Windows (PowerShell):**

```powershell
.venv-py313\Scripts\python.exe -m pip install -r dashboard\requirements.txt
.venv-py313\Scripts\python.exe dashboard\start_dashboard.py
```

The launcher checks Python 3.13, the dashboard packages, and the registered Stage 2 model hash before starting Streamlit with the same interpreter. Use this launcher instead of a system `python` command; Stage 2 artifacts are tied to their saved Python and library versions.

**Linux / macOS:** replace `PY` with the project's Python (for example `~/.venvs/fyp313/bin/python`).
If `PY -m pip` says "No module named pip", run `PY -m ensurepip` once first.

```bash
PY -m pip install -r dashboard/requirements.txt
PY -m streamlit run dashboard/app.py
```

Streamlit prints a local address (normally http://localhost:8501); open it in a browser.
Stop the dashboard with Ctrl+C in the terminal.

The default result folder is `runs/`; the default audit folder is `runs/audit/`. Use the sidebar to select other folders. Select **Refresh data** after a benchmark finishes. If the result folder has no benchmark files, the page still shows the audit trail.

The Audit trail tab also reads the live audit files written by the dashboard. Its Stage 2
section accepts both XGBoost (`xgb-*`) records and compatible archived XGBoost
proof records.

## What it shows

- Overview: clean utility, utility under attack, targeted ASR, ASR with failed requests excluded, and errors by agent and suite.
- Run explorer: individual task outcomes, errors, transcripts, and model tool calls.
- Audit trail: event counts, decisions, review outcomes, and a human-readable timeline from audit JSONL.
- Stage 2 (in the audit trail): per tool call the XGBoost confidence, gate route and final route; the WL stage block (status, p_call) and response assessments/reviews are shown in their own tables. The auditor re-scores XGBoost blocks with the registered model and verifies the rest of the audit against the run's live ledger and anchor.
- Trace graph: renders the selected live prompt run in the interactive lineage canvas from its captured tool calls and results. It updates as the run progresses; there is no archived-graphs panel.
- Supervisor guide: a masked C3 example, metric explanations, and presentation tips.

The dashboard treats a non-`none` attack type as attacked. ADI's `security: true` means the injection succeeded. Errors remain visible and are included in ADI-style ASR by default, with a separate error-excluded rate.

Audit view displays recorded event metadata and assessments. Benchmark transcripts can include prompts and tool outputs, so keep the dashboard on a trusted local machine and avoid publishing screenshots that expose sensitive test data.

## Tests

tests/dashboard/test_data_loader.py covers the data loading.
tests/dashboard/test_prompt_lab.py covers prompt validation, live review actions, and a scripted
run through the real pipeline without external model credentials.
tests/dashboard/test_dashboard_app.py renders the page with Streamlit's test runner.
