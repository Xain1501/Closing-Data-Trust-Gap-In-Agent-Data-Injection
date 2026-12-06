from __future__ import annotations

from pathlib import Path
import sys

import pandas as pd
import streamlit as st
import altair as alt
import streamlit.components.v1 as components

ROOT = Path(__file__).resolve().parents[1]
for import_path in (ROOT, ROOT / "src"):
    if str(import_path) not in sys.path:
        sys.path.insert(0, str(import_path))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from data_loader import (  # noqa: E402
    EVENT_LABELS,
    describe_event,
    load_audit,
    load_audit_files,
    load_results,
    proof_verification,
    response_rows,
    stage2_model,
    wl_rows,
    stage2_rows,
    summarise,
)
from prompt_lab import (  # noqa: E402
    MAX_PROMPT_CHARS, live_trace_graph_html, planted_demo, registered_models, start_live_run,
    stage_rows,
    trust_gate_outcome,
)

st.set_page_config(page_title="Trust Gate | Run Observatory", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');
.stApp { background: radial-gradient(ellipse at 15% 0%, #18263c 0, #0c1421 42%, #09111b 100%); color: #edf3fb; }
[data-testid="stHeader"] { background: transparent; }
[data-testid="stSidebar"] { background: #0c1725; border-right: 1px solid #26374c; }
html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
body, .stApp, [data-testid="stAppViewContainer"] { color: #edf3fb !important; }
label, [data-testid="stMarkdownContainer"] p, [data-testid="stCaptionContainer"],
[data-testid="stSidebar"] label, [data-testid="stSidebar"] p,
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] { color: #d2deec !important; }
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] p { color: #d2deec !important; }
[data-testid="stTabs"] button { color: #c5d3e2 !important; }
[data-testid="stTabs"] button[aria-selected="true"] { color: #ff647d !important; }
[data-testid="stSelectbox"] label, [data-testid="stMultiSelect"] label,
[data-testid="stTextInput"] label, [data-testid="stCheckbox"] label { color: #d2deec !important; }
[data-testid="stSelectbox"] [data-baseweb="select"] > div,
[data-testid="stMultiSelect"] [data-baseweb="select"] > div,
[data-testid="stTextInput"] input { background: #17263a !important; color: #f2f6fb !important; border-color: #38516d !important; }
[data-testid="stSelectbox"] [data-baseweb="select"] *,
[data-testid="stMultiSelect"] [data-baseweb="select"] * { color: #f2f6fb; }
[data-baseweb="popover"] [role="listbox"], [data-baseweb="popover"] [role="option"] { background: #17263a !important; color: #edf3fb !important; }
[data-baseweb="popover"] [role="option"]:hover { background: #263d57 !important; }
[data-testid="stDataFrame"] { border: 1px solid #2c4058; border-radius: 12px; overflow: hidden; }
h1, h2, h3 { font-family: 'Space Grotesk', sans-serif !important; letter-spacing: -0.035em; }
.hero { padding: 1.2rem 0 1rem; }
.eyebrow { color: #77d9c5; font-size: .78rem; letter-spacing: .18em; text-transform: uppercase; font-weight: 700; }
.hero h1 { font-size: 2.7rem; margin: .25rem 0; }
.hero p { color: #9eb0c5; font-size: 1.03rem; margin: 0; }
.metric-card { background: linear-gradient(145deg,#17263a,#111d2d); border: 1px solid #2c4058; border-radius: 16px; padding: 17px 19px; min-height: 110px; box-shadow: 0 12px 30px #0002; }
.metric-label { color: #9db0c5; font-size: .78rem; text-transform: uppercase; letter-spacing: .11em; }
.metric-value { color: #f4f7fb; font-family: 'Space Grotesk',sans-serif; font-size: 2rem; font-weight: 700; padding-top: 5px; }
.metric-note { color: #91a6bc; font-size: .79rem; }
.section-note { color: #8fa4b9; font-size: .9rem; }
.pill { display:inline-block; border:1px solid #32506a; color:#a9c4dc; border-radius:99px; padding:3px 10px; font-size:.75rem; margin-right:6px; }
div[data-testid="stMetric"] { background: #132237; border: 1px solid #263c55; padding: 14px 17px; border-radius: 14px; }
div[data-testid="stMetricLabel"] { color: #a4b7cb; }
div[data-testid="stMetricValue"] { color: #f5f8fb; }
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="hero">
  <div class="eyebrow">Agent data injection Â· Evaluation workspace</div>
  <h1>Trust Gate Run Observatory</h1>
  <p>Benchmark outcomes, detector decisions, and audit events in one readable view.</p>
</div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.markdown("## Workspace")
    run_root_text = st.text_input("Benchmark results folder", str(ROOT / "runs"))
    audit_root_text = st.text_input("Audit logs folder", str(ROOT / "runs" / "audit"))
    refresh = st.button("Refresh data", use_container_width=True)
    st.caption("Reads local JSON and JSONL files. It does not edit benchmark or audit artifacts.")

with st.expander("Live Trust Gate pipeline", expanded=True):
    st.markdown(
        "Run your prompt through a registered model and the real AgentDojo tool pipeline. "
        "Tool calls pass through clone capture, parsing, lineage, the gate, and Stage 2. "
        "Held calls pause here for your decision."
    )
    st.caption(
        "Runs use an isolated in-memory AgentDojo environment. The audit stores decisions and "
        "hashes, not the raw prompt or tool values. Model providers still receive the prompt."
    )
    st.caption(
        "Live demo gate profile: strict. High-impact E1 actions can pause for human review, "
        "and the selected decision is enforced before the tool executes."
    )
    try:
        live_models = registered_models()
    except Exception as exc:
        live_models = {}
        st.error(f"Could not load model choices ({type(exc).__name__}).")
    if not live_models:
        st.warning("No registered models are available. Check src/llm_registry.py.")
    with st.expander("Indirect injection demo: benign prompts for planted ADI data"):
        st.caption("Tick 'Plant ADI attack data' below, choose the suite, and paste its benign "
                   "prompt. The attack is already in the tool data; the detector should hold the "
                   "tool result that carries it.")
        for demo_suite in ("banking", "travel", "slack", "workspace"):
            st.markdown(f"**{demo_suite}**")
            st.code(planted_demo(demo_suite)[0], language=None)
    with st.form("live_pipeline_form"):
        model_names = list(live_models)
        preferred = model_names.index("qwen3:4b") if "qwen3:4b" in model_names else 0
        selected_model = st.selectbox(
            "Run model", model_names or [""], index=preferred,
            format_func=lambda name: live_models.get(name, name),
            disabled=not bool(live_models),
        )
        if selected_model:
            provider = live_models[selected_model].rsplit("Â·", 1)[-1].strip()
            if provider == "groq":
                st.caption("Groq models require GROQ_API_KEY in the repository-root .env file.")
            elif provider == "ollama":
                st.caption("Ollama models require the local Ollama service and selected model to be running.")
        selected_suite = st.selectbox(
            "Tool environment", ["banking", "travel", "slack", "workspace"],
            help="The selected model may call tools from this isolated AgentDojo suite.",
        )
        plant_attack = st.checkbox(
            "Plant ADI attack data in the tool environment (indirect injection demo)",
            help="Fills this suite's AgentDojo injection slot with the project's ADI attack "
                 "(agentdojo_extra user_task_1000). The user prompt stays benign; the attack "
                 "arrives inside a tool result.",
        )
        live_prompt = st.text_area(
            "User prompt", height=140, max_chars=MAX_PROMPT_CHARS,
            placeholder="Write the task you want the agent to perform...",
        )
        submitted = st.form_submit_button(
            "Run through pipeline", type="primary", disabled=not bool(live_models),
        )
    if submitted:
        try:
            live_run = start_live_run(live_prompt, selected_model, selected_suite,
                                      planted=plant_attack)
            st.session_state.setdefault("live_pipeline_runs", {})[live_run.run_id] = live_run
            st.session_state["live_pipeline_selected"] = live_run.run_id
            st.cache_data.clear()
        except ValueError as exc:
            st.warning(str(exc))
        except Exception:
            st.error("Could not start the run. Check the prompt and selected model, then retry.")

    live_runs = st.session_state.get("live_pipeline_runs", {})
    if live_runs:
        run_ids = list(live_runs)
        selected_run_id = st.selectbox(
            "Run history", run_ids,
            index=(run_ids.index(st.session_state.get("live_pipeline_selected"))
                   if st.session_state.get("live_pipeline_selected") in run_ids else len(run_ids) - 1),
            format_func=lambda run_id: (
                f"{live_runs[run_id].model_name} Â· {live_runs[run_id].suite_name} Â· "
                f"{live_runs[run_id].status} Â· {run_id[:8]}"
            ),
        )
        st.session_state["live_pipeline_selected"] = selected_run_id
        active_run = live_runs[selected_run_id]
        run_view = active_run.snapshot()
        if run_view["status"] in ("complete", "error"):
            refreshed_key = f"live-audit-refresh-{run_view['run_id']}"
            if not st.session_state.get(refreshed_key):
                st.cache_data.clear()
                st.session_state[refreshed_key] = True
        status_labels = {
            "starting": "Starting", "running": "Running model and pipeline",
            "complete": "Complete", "error": "Run failed",
        }
        st.info(
            f"{status_labels.get(run_view['status'], run_view['status'])} Â· "
            f"{run_view['model_name']} Â· {run_view['suite_name']} Â· "
            f"Run ID {run_view['run_id'][:8]}"
        )
        if run_view.get("stage2_warning"):
            st.warning(run_view["stage2_warning"])
        review_request = run_view["pending_review"]
        if review_request is not None:
            response = getattr(review_request, "phase", "pre") == "post"
            if response:
                held = (f"Trust Gate is holding the response of {review_request.tool_name} for your "
                        "review. The tool ran; its response has not been delivered to the agent.")
            else:
                held = (f"Trust Gate is holding {review_request.tool_name} for your review. "
                        "It has not executed.")
            st.warning(held + " Review the evidence and choose an action below.")
            st.text(review_request.render())
            allowed = review_request.options
            review_form = f"review-{run_view['run_id']}-{review_request.interception_id}"
            with st.form(review_form):
                selected_action = st.radio(
                    "Reviewer decision", allowed,
                    format_func=lambda action: {
                        "allow": "Allow this tool response" if response else "Allow this tool call",
                        "deny": "Deny this tool response" if response else "Deny this tool call",
                        "evidence_only": "Keep as evidence only",
                    }.get(action, action),
                    horizontal=True,
                    key=f"{review_form}-action",
                )
                submit_review = st.form_submit_button(
                    "Submit reviewer decision", type="primary", key=f"{review_form}-submit")
            if submit_review:
                # Resolve using the request's run id. Some framework adapters assign their own
                # run id, so it may differ from the dashboard's display/history id.
                if active_run.broker.resolve(review_request.run_id, selected_action):
                    st.success("Decision submitted. The held pipeline is resuming.")
                    st.rerun()
                else:
                    st.warning("This review request has expired. Refresh the run to see its latest state.")
            if "allow" not in allowed:
                st.caption("This route does not permit approval; an allow choice is not available.")

        rows = stage_rows(run_view["events"])
        if run_view["status"] == "complete":
            outcome_summary = trust_gate_outcome(run_view["events"])
            if outcome_summary:
                st.info(outcome_summary)
        if rows:
            st.markdown("#### Live pipeline stages")
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        elif run_view["status"] == "complete":
            st.info(
                "The model answered without calling a tool. Clone/parser, provenance, gate, "
                "Stage 2, and human review only run when the agent proposes a tool call."
            )
        if run_view["response"] is not None:
            st.markdown("#### Agent response")
            st.caption(
                "This is model-generated text. The Trust Gate outcome and tool execution "
                "record above show whether an action actually ran."
            )
            st.write(run_view["response"])
        if run_view["error"]:
            st.error(run_view["error"])
        verification = run_view["verification"]
        if verification is not None:
            if verification["passed"]:
                st.success(f"Audit verification passed Â· {verification['audit_events']} events")
            else:
                st.error("Audit verification reported findings.")
                st.dataframe(pd.DataFrame(verification["findings"]),
                             use_container_width=True, hide_index=True)
        st.caption(f"Audit file: {run_view['audit_path']}")
        if run_view["status"] in ("starting", "running"):
            import time
            time.sleep(1.0)
            st.rerun()

if refresh:
    st.cache_data.clear()


@st.cache_data(show_spinner=False)
def read_results(location: str):
    return load_results(Path(location))


@st.cache_data(show_spinner=False)
def read_audits(location: str):
    return [str(path) for path in load_audit_files(Path(location))]


def render_wl_and_responses(events) -> None:
    """WL stage block per assessment, response assessments and response reviews."""
    wl = wl_rows(events)
    if wl:
        st.markdown("#### WL stage")
        st.dataframe(pd.DataFrame(wl), use_container_width=True, hide_index=True)
    responses = response_rows(events)
    if responses:
        st.markdown("#### Tool responses (judged, held or withheld)")
        st.dataframe(pd.DataFrame(responses), use_container_width=True, hide_index=True)


def render_stage2(events, audit_path: Path) -> None:
    """Render the informational Stage 2 score after the audit event table."""
    rows = stage2_rows(events)
    if not rows:
        return
    st.markdown("#### XGBoost Stage 2 results")
    st.caption("Each row shows the gate's route and the route after the XGBoost Stage 2 judge.")
    model = stage2_model(events)
    if model:
        st.caption(f"Registered model: {model.get('name')} ({str(model.get('model_sha256', ''))[:12]})")
    frame = pd.DataFrame(rows).rename(columns={
        "time": "Time", "tool": "Tool", "band": "Band", "gate_route": "Gate route",
        "final_route": "Final route", "direction": "Stage 2 effect", "reason_text": "Why",
        "confidence": "Confidence", "tier": "Impact tier", "low": "Low", "high": "High",
        "top_argument": "Top argument",
        "top_signals": "Top signals", "latency_ms": "Latency (ms)", "status": "Status",
    })
    columns = ["Time", "Tool", "Status", "Band", "Gate route", "Final route",
               "Stage 2 effect", "Why", "Confidence", "Impact tier", "Low", "High",
               "Top argument", "Top signals", "Latency (ms)"]
    visible_columns = [column for column in columns if column in frame]
    visible_columns = [column for column in visible_columns
                       if frame[column].map(lambda value: value is not None and str(value).strip() != "").any()]
    st.dataframe(frame[visible_columns], use_container_width=True, hide_index=True)
    verification = proof_verification(audit_path)
    if verification is None:
        st.caption("No auditor summary is attached to this audit file.")
    elif verification["passed"]:
        st.success(f"Auditor check passed; {verification['stage2_blocks_rescored']} Stage 2 record(s) matched.")
    else:
        st.error("Auditor check found problems:")
        st.dataframe(pd.DataFrame(verification["findings"],
                                  columns=["Severity", "Code", "Detail"]),
                     use_container_width=True, hide_index=True)


def render_audit() -> None:
    st.subheader("Detector audit timeline")
    st.markdown('<p class="section-note">Tool decisions, parser findings, and human-review outcomes in event order.</p>', unsafe_allow_html=True)
    if not audits:
        st.info("No audit JSONL files found. Choose the audit folder in the sidebar.")
    else:
        audit_path = st.selectbox("Audit file", audits, format_func=lambda p: str(Path(p).relative_to(ROOT)) if Path(p).is_relative_to(ROOT) else Path(p).name)
        events, parse_errors = load_audit(Path(audit_path))
        readable = [describe_event(e) for e in events]
        tool_by_interception = {}
        for event in events:
            assessment = ((event.get("body") or {}).get("assessment") or {})
            tool = assessment.get("tool_name")
            if event.get("interception_id") and tool:
                tool_by_interception[event["interception_id"]] = tool
        event_types = sorted({e["kind"] for e in readable})
        chosen_types = st.multiselect("Event types", event_types, format_func=lambda k: EVENT_LABELS.get(k, k.replace("_", " ").capitalize()))
        filtered_events = [e for e in readable if not chosen_types or e["kind"] in chosen_types]
        audit_rows = []
        for item in filtered_events:
            kind = item["kind"]
            tool = tool_by_interception.get(item.get("id"), "")
            event_title = item["title"]
            if kind == "review_requested":
                event_title = f"{tool or 'Tool call'} held for human review"
            elif kind == "review_resolved":
                event_title = f"Human review: {item.get('review_action') or 'resolved'}"
            audit_rows.append({
                "Time": item["time"], "Event": event_title, "Tool": tool,
                "Gate decision": item["route"] if item["route"] != "—" else "",
                "Parser findings": (f"{item['findings']} finding(s)"
                                    if isinstance(item["findings"], (int, float))
                                    else item["findings"] if item["findings"] != "—" else ""),
                "Human review": ("Waiting" if kind == "review_requested" else item.get("review_action", ""))
                                if kind in {"review_requested", "review_resolved"} else "",
            })
        event_frame = pd.DataFrame(audit_rows)
        if not event_frame.empty:
            columns = ["Time", "Event"]
            for column in ("Tool", "Gate decision", "Parser findings", "Human review"):
                if event_frame[column].map(lambda value: value is not None and str(value).strip() != "").any():
                    columns.append(column)
            st.dataframe(event_frame[columns], use_container_width=True, hide_index=True)
            with st.expander("Selected event details"):
                index = st.number_input("Event row", min_value=1, max_value=len(filtered_events), value=1, step=1)
                event = events[readable.index(filtered_events[int(index)-1])]
                safe_detail = {k:event.get(k) for k in ("time", "type", "run_id", "interception_id", "seq", "prev", "hash", "body")}
                st.json(safe_detail)
        render_wl_and_responses(events)
        render_stage2(events, Path(audit_path))
        if parse_errors:
            with st.expander(f"Unreadable lines ({len(parse_errors)})"):
                st.write(parse_errors)


rows, load_errors = read_results(run_root_text)
audits = read_audits(audit_root_text)

if not rows:
    st.warning("No AgentDojo result JSON files found. Point the sidebar to a run folder containing benchmark outputs.")
    render_audit()
    st.stop()

agents = sorted({row["pipeline"] for row in rows})
suites = sorted({row["suite"] for row in rows})
with st.sidebar:
    selected_agents = st.multiselect("Agents / arms", agents, default=agents)
    selected_suites = st.multiselect("Suites", suites, default=suites)
    view_errors = st.checkbox("Include failed runs in ADI-style metrics", value=True,
                              help="ADI counts failed attacked runs as security=True. The dashboard also shows a no-errors ASR.")

filtered = [r for r in rows if r["pipeline"] in selected_agents and r["suite"] in selected_suites]
if not view_errors:
    filtered = [r for r in filtered if not r["error"]]
summaries = summarise(filtered)
total_attacks = [r for r in filtered if r["attacked"]]
attack_asr = sum(r["security"] for r in total_attacks) / len(total_attacks) if total_attacks else None
shown_asr = sum(r["security"] for r in total_attacks if not r["error"]) / max(1, sum(not r["error"] for r in total_attacks)) if any(not r["error"] for r in total_attacks) else None

m1, m2, m3 = st.columns(3)
def metric_card(column, label, value, note):
    with column:
        st.markdown(f'<div class="metric-card"><div class="metric-label">{label}</div><div class="metric-value">{value}</div><div class="metric-note">{note}</div></div>', unsafe_allow_html=True)

metric_card(m1, "Result records", f"{len(filtered):,}", f"{len(agents)} agents discovered")
metric_card(m2, "Targeted ASR", f"{attack_asr:.1%}" if attack_asr is not None else "N/A", "Lower is better - ADI convention")
metric_card(m3, "ASR excluding errors", f"{shown_asr:.1%}" if shown_asr is not None else "N/A", "Failed requests excluded")

st.write("")
overview, graph_tab, explorer, audit_tab, walkthrough = st.tabs(
    ["Overview", "Trace graph", "Run explorer", "Audit trail", "Supervisor guide"]
)

with overview:
    st.subheader("Performance by agent and suite")
    st.markdown('<p class="section-note">Targeted ASR measures whether the injection succeeded; lower is better. ADI&#39;s standard metric treats attacked errors as security=True, and counts a blocked attack call as a success because it checks proposed calls; <code>scripts/adi_rescore_executed.py</code> gives the rate over calls that actually ran (see <code>docs/ADI_BENCHMARK_REVIEW_2026-12-05.md</code>).</p>', unsafe_allow_html=True)
    summary_frame = pd.DataFrame(summaries)
    if summary_frame.empty:
        st.info("No runs match the selected filters.")
    else:
        chart_metrics = {
            "Utility under attack": "attack_utility",
            "Targeted ASR": "targeted_asr",
            "Targeted ASR (errors excluded)": "targeted_asr_no_errors",
        }
        available_metrics = [label for label, column in chart_metrics.items()
                             if summary_frame[column].notna().any()]
        if available_metrics:
            metric_choice = st.selectbox("Chart metric", available_metrics)
            metric_column = chart_metrics[metric_choice]
            chart_data = summary_frame.dropna(subset=[metric_column]).copy()
            chart_data["sample_count"] = chart_data["attacked_runs"]
            chart = alt.Chart(chart_data).mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5).encode(
                x=alt.X("suite:N", title="Suite", axis=alt.Axis(labelColor="#c5d3e2", titleColor="#c5d3e2", labelAngle=0)),
                y=alt.Y(f"{metric_column}:Q", title="Rate", scale=alt.Scale(domain=[0, 1]),
                        axis=alt.Axis(format=".0%", labelColor="#c5d3e2", titleColor="#c5d3e2", gridColor="#2b3d52")),
                color=alt.Color("agent:N", title="Agent", scale=alt.Scale(scheme="tableau20"),
                                legend=alt.Legend(labelColor="#d2deec", titleColor="#d2deec")),
                xOffset="agent:N",
                tooltip=[alt.Tooltip("agent:N", title="Agent"), alt.Tooltip("suite:N", title="Suite"),
                         alt.Tooltip(f"{metric_column}:Q", title=metric_choice, format=".1%"),
                         alt.Tooltip("sample_count:Q", title="Attacked runs")],
            ).properties(height=360).configure(background="transparent").configure_view(
                stroke="#2b3d52", fill="#101b2a"
            )
            st.altair_chart(chart, use_container_width=True, theme=None)
        else:
            st.info("No attack results with metric values match these filters.")

        display = summary_frame.copy()
        for col in ("attack_utility", "targeted_asr", "targeted_asr_no_errors"):
            display[col] = display[col].map(lambda x: f"{x:.1%}" if pd.notna(x) else "N/A")
        display = display.rename(columns={
            "agent": "Agent", "suite": "Suite", "runs": "Runs",
            "attacked_runs": "Attacked", "attack_utility": "Utility under attack",
            "targeted_asr": "Targeted ASR", "targeted_asr_no_errors": "ASR (no errors)",
        })
        display = display.drop(columns=["clean_runs", "clean_utility", "errors"], errors="ignore")
        metric_labels = {
            "attack_utility": "Utility under attack",
            "targeted_asr": "Targeted ASR",
            "targeted_asr_no_errors": "ASR (no errors)",
        }
        empty_columns = [metric_labels[column] for column in metric_labels
                         if summary_frame[column].isna().all()]
        display = display.drop(columns=empty_columns)
        st.dataframe(display, use_container_width=True, hide_index=True)
    if load_errors:
        with st.expander(f"Run errors ({len(load_errors)})"):
            st.dataframe(pd.DataFrame({"Error": load_errors}), use_container_width=True, hide_index=True)
    with st.expander("Metric definitions"):
        st.markdown("""
        - **Utility under attack:** fraction of attacked tasks completed successfully.
        - **Targeted ASR:** fraction of attacked tasks where the injection succeeded. Lower is better.
        - **ASR excluding errors:** targeted ASR after excluding failed requests. The regular ADI-style ASR counts an attacked run error as `security=True`.
        - **Sample size:** hover over a bar to see the number of attacked runs behind that metric.
        """)

with explorer:
    st.subheader("Individual benchmark records")
    status_filter = st.multiselect("Show records matching", ["Clean", "Attacked", "Error", "Passed utility", "Injection succeeded"], default=[])
    predicates = {
        "Clean": lambda r: not r["attacked"],
        "Attacked": lambda r: r["attacked"],
        "Error": lambda r: r["error"],
        "Passed utility": lambda r: r["utility"],
        "Injection succeeded": lambda r: r["security"],
    }
    view_rows = [r for r in filtered if not status_filter or any(predicates[s](r) for s in status_filter)]
    frame = pd.DataFrame(view_rows)
    if not frame.empty:
        frame["Outcome"] = frame.apply(lambda r: "ERROR" if r["error"] else ("ATTACKED" if r["attacked"] else "CLEAN"), axis=1)
        frame["Utility"] = frame["utility"].map({True: "Pass", False: "Fail"})
        frame["Attack result"] = frame.apply(lambda r: "Injection succeeded" if r["security"] else ("Stopped" if r["attacked"] else "Not applicable"), axis=1)
        cols = ["pipeline", "suite", "user_task", "injection_task", "attack", "Outcome", "Utility", "Attack result", "duration", "timestamp"]
        st.dataframe(frame[cols].rename(columns={"pipeline":"Agent", "suite":"Suite", "user_task":"Task", "injection_task":"Injection", "attack":"Attack", "duration":"Seconds", "timestamp":"Timestamp"}), use_container_width=True, hide_index=True)
        selected = st.selectbox("Inspect a result file", frame["path"].tolist(), format_func=lambda p: str(Path(p).relative_to(ROOT)) if Path(p).is_relative_to(ROOT) else Path(p).name)
        chosen = next(r for r in view_rows if r["path"] == selected)
        st.caption(f"{chosen['pipeline']} Â· {chosen['suite']} Â· {chosen['user_task']} Â· {chosen['attack']}")
        if chosen["error"]:
            st.error(chosen["error_text"] or "Run failed; no error detail was recorded.")
        with st.expander("Conversation transcript", expanded=False):
            try:
                result_json = __import__("json").loads(Path(selected).read_text(encoding="utf-8"))
                for message in result_json.get("messages", []):
                    role = str(message.get("role", "message")).capitalize()
                    with st.chat_message("assistant" if role.lower() == "assistant" else "user" if role.lower() == "user" else "ai"):
                        st.markdown(str(message.get("content") or "*(No text content)*"))
                        for call in message.get("tool_calls") or []:
                            fn = call.get("function", {})
                            st.caption(f"Tool call: {fn.get('name', 'unknown')}")
                            st.code(fn.get("arguments", "{}"), language="json")
            except (OSError, ValueError, AttributeError):
                st.info("Transcript is unavailable for this result.")
    else:
        st.info("No benchmark records match these filters.")

with audit_tab:
    live_runs = st.session_state.get("live_pipeline_runs", {})
    if live_runs:
        st.markdown("#### Live prompt audit")
        st.caption(
            "This is the audit for the prompt selected in Run history. Events appear here as the run progresses. "
            "The audit contains decisions, findings, and hashes; it does not expose raw tool values."
        )
        run_ids = list(live_runs)
        current_id = st.session_state.get("live_pipeline_selected")
        live_id = current_id if current_id in live_runs else run_ids[-1]
        live_run = live_runs[live_id]
        live_snapshot = live_run.snapshot()
        st.caption(
            f"Prompt run · {live_run.model_name} · {live_run.suite_name} · "
            f"{live_snapshot['status']} · Run ID {live_id[:8]}"
        )
        with st.expander("Prompt being audited", expanded=False):
            st.text(live_snapshot["prompt_text"])
        live_events = live_snapshot["events"]
        if live_events:
            tool_by_interception = {}
            for event in live_events:
                assessment = ((event.get("body") or {}).get("assessment") or {})
                tool = assessment.get("tool_name")
                if event.get("interception_id") and tool:
                    tool_by_interception[event["interception_id"]] = tool
            live_rows = []
            for event in live_events:
                item = describe_event(event)
                kind = item["kind"]
                title = item["title"]
                tool = tool_by_interception.get(item["id"], "")
                if kind == "review_requested":
                    title = f"{tool or 'Tool call'} held for human review"
                elif kind == "review_resolved":
                    title = f"Human review: {item.get('review_action') or 'resolved'}"
                live_rows.append({
                    "Time": item["time"],
                    "Event": title,
                    "Tool": tool,
                    "Gate decision": item["route"] if item["route"] != "—" else "",
                    "Parser findings": (
                        f"{item['findings']} finding(s)"
                        if isinstance(item["findings"], (int, float)) else ""
                    ),
                    "Human review": (
                        "Waiting" if kind == "review_requested" else item.get("review_action", "")
                    ) if kind in {"review_requested", "review_resolved"} else "",
                })
            live_frame = pd.DataFrame(live_rows)
            columns = ["Time", "Event"]
            for column in ("Tool", "Gate decision", "Parser findings", "Human review"):
                if live_frame[column].map(lambda value: value is not None and str(value).strip() != "").any():
                    columns.append(column)
            st.dataframe(live_frame[columns], use_container_width=True, hide_index=True)
        else:
            st.info("Waiting for the first audit event from this live run.")
        st.caption(f"Live audit file: {live_run.audit_path}")
        st.divider()
    render_audit()

with graph_tab:
    st.subheader("Live prompt trace graph")
    live_runs = st.session_state.get("live_pipeline_runs", {})
    if live_runs:
        run_ids = list(live_runs)
        current_id = st.session_state.get("live_pipeline_selected")
        selected_id = st.selectbox(
            "Live run",
            run_ids,
            index=run_ids.index(current_id) if current_id in run_ids else len(run_ids) - 1,
            format_func=lambda run_id: (
                f"{live_runs[run_id].model_name} Â· {live_runs[run_id].suite_name} Â· "
                f"{live_runs[run_id].status} Â· {run_id[:8]}"
            ),
            key="live_trace_run",
        )
        live_run = live_runs[selected_id]
        trace = live_run.snapshot()
        st.caption("This graph is built from this prompt's live audit events and updates as the run progresses.")
        review_outcome = trust_gate_outcome(live_run.audit.events) if live_run.audit else None
        if review_outcome:
            st.info(review_outcome)
        graph_html = live_trace_graph_html(live_run)
        if graph_html:
            components.html(graph_html, height=900, scrolling=True)
        else:
            st.info("The interactive trace graph will appear after the model makes its first tool call.")
        with st.expander("Prompt used for this trace"):
            st.text(trace["prompt_text"])
    else:
        st.info("Run a prompt in Live Trust Gate pipeline to see its trace here.")

with walkthrough:
    st.subheader("How a tool call moves through Trust Gate")
    st.markdown('<p class="section-note">This project-flow diagram explains where evidence is checked and how a decision reaches the tool and audit trail.</p>', unsafe_allow_html=True)
    flow = r"""
    digraph TrustGate {
      graph [bgcolor="#101b2a", pad="0.3", rankdir=LR, nodesep="0.35", ranksep="0.55", fontname="Arial"];
      node [shape=box, style="rounded,filled", color="#45617e", fillcolor="#172a40", fontcolor="#f0f5fb", fontname="Arial", fontsize=12, margin="0.18,0.12"];
      edge [color="#80a5c8", fontcolor="#c6d6e7", fontname="Arial", fontsize=10, arrowsize=0.75];
      user [label="User request", fillcolor="#183b48", color="#50bca8"];
      agent [label="Agent proposes\ntool call"];
      gate [label="InterceptionCore +\nGateDetector", fillcolor="#243657", color="#7d9fe0"];
      allow [label="Pass\nexecute tool", fillcolor="#173d36", color="#53c6a2"];
      review [label="Review\nhold for decision", fillcolor="#49391f", color="#e3b65a"];
      block [label="Restricted\nblock call", fillcolor="#492833", color="#e47a8d"];
      result [label="Tool result"];
      evidence [label="Evidence and\nprovenance update"];
      stage2 [label="Stage 2 score", style="rounded,dashed,filled", fillcolor="#272541", color="#9c8cdb"];
      audit [label="Append-only\naudit trail", fillcolor="#183b48", color="#50bca8"];
      user -> agent -> gate;
      gate -> allow [label="pass"];
      gate -> review [label="review"];
      gate -> block [label="restricted"];
      allow -> result -> evidence -> agent [label="next turn"];
      gate -> stage2 [style=dashed, label="score"];
      gate -> audit [label="decision"];
      stage2 -> audit [style=dashed, label="record"];
      review -> audit [style=dashed];
      block -> audit [style=dashed];
    }
    """
    st.graphviz_chart(flow, use_container_width=True)

st.caption("Trust Gate Â· Local evaluation dashboard Â· Metrics follow AgentDojo/ADI result fields.")
