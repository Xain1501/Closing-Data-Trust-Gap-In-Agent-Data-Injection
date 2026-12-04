# Trust Gate Run Observatory

Local Streamlit dashboard for browsing AgentDojo result JSON files and Trust Gate audit JSONL files. It is optional and does not change benchmark execution or stored artifacts.

## Start

From the repository root, install the dashboard dependencies into the project environment and launch it:

```powershell
.venv-py313\Scripts\python.exe -m pip install -r dashboard\requirements.txt
.venv-py313\Scripts\python.exe -m streamlit run dashboard\app.py
```

The default result folder is `runs/`; the default audit folder is `runs/audit/`. Use the sidebar to select other folders. Select **Refresh data** after a benchmark finishes.

## What it shows

- Overview: clean utility, utility under attack, targeted ASR, ASR with failed requests excluded, and errors by agent and suite.
- Run explorer: individual task outcomes, errors, transcripts, and model tool calls.
- Audit trail: event counts, decisions, review outcomes, and a human-readable timeline from audit JSONL.
- Trace graph: embeds saved interactive HTML graphs from `out/session_graphs/` by default. The banking attack-vs-clean comparison is selected first when available.
- Supervisor guide: a masked C3 example, metric explanations, and presentation tips.

The dashboard treats a non-`none` attack type as attacked. ADI's `security: true` means the injection succeeded. Errors remain visible and are included in ADI-style ASR by default, with a separate error-excluded rate.

Audit view displays recorded event metadata and assessments. Benchmark transcripts can include prompts and tool outputs, so keep the dashboard on a trusted local machine and avoid publishing screenshots that expose sensitive test data.
