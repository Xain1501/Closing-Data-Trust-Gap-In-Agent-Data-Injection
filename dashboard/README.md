# Trust Gate Run Observatory

Local Streamlit dashboard for browsing AgentDojo result JSON files and Trust Gate audit JSONL files. It is optional and does not change benchmark execution or stored artifacts.

## Start

Run these from the repository root.

**Windows (PowerShell):**

```powershell
.venv-py313\Scripts\python.exe -m pip install -r dashboard\requirements.txt
.venv-py313\Scripts\python.exe -m streamlit run dashboard\app.py
```

**Linux / macOS:** replace `PY` with the project's Python (for example `~/.venvs/fyp313/bin/python`).
If `PY -m pip` says "No module named pip", run `PY -m ensurepip` once first.

```bash
PY -m pip install -r dashboard/requirements.txt
PY -m streamlit run dashboard/app.py
```

Streamlit prints a local address (normally http://localhost:8501); open it in a browser.
Stop the dashboard with Ctrl+C in the terminal.

The default result folder is `runs/`; the default audit folder is `runs/audit/`. Use the sidebar to select other folders. Select **Refresh data** after a benchmark finishes. If the result folder has no benchmark files, the page still shows the audit trail.

To look at XGBoost Stage 2 decisions without a benchmark, point **Audit logs folder** at the
`audit/` folder written by `scripts/xgb_stage2/e2e_proof.py --out <folder>` (it needs a
registered model).

## What it shows

- Overview: clean utility, utility under attack, targeted ASR, ASR with failed requests excluded, and errors by agent and suite.
- Run explorer: individual task outcomes, errors, transcripts, and model tool calls.
- Audit trail: event counts, decisions, review outcomes, and a human-readable timeline from audit JSONL.
- XGBoost Stage 2 (in the audit trail): per tool call the band, gate route vs final route, whether Stage 2 raised, cleared or kept it and why, the classifier confidence against the tier's low/high cut-offs, the argument and signals that weighed most, latency, and the model the run declared. For runs of the end-to-end proof it also shows the auditor's result (every Stage 2 record re-scored with the registered model); other audit files need `audit_verify` with the run's ledger.
- Trace graph: embeds saved interactive HTML graphs from `out/session_graphs/` by default. The banking attack-vs-clean comparison is selected first when available.
- Supervisor guide: a masked C3 example, metric explanations, and presentation tips.

The dashboard treats a non-`none` attack type as attacked. ADI's `security: true` means the injection succeeded. Errors remain visible and are included in ADI-style ASR by default, with a separate error-excluded rate.

Audit view displays recorded event metadata and assessments. Benchmark transcripts can include prompts and tool outputs, so keep the dashboard on a trusted local machine and avoid publishing screenshots that expose sensitive test data.

## Tests

`tests/dashboard/test_data_loader.py` covers the data loading (no extra packages needed).
`tests/dashboard/test_dashboard_app.py` renders the page with Streamlit's test runner and is
skipped unless the packages in `requirements.txt` are installed.
