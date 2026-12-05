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
    audit_counts,
    describe_event,
    load_audit,
    load_audit_files,
    load_results,
    proof_verification,
    stage2_model,
    stage2_rows,
    stage2_summary,
    summarise,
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
  <div class="eyebrow">Agent data injection · Evaluation workspace</div>
  <h1>Trust Gate Run Observatory</h1>
  <p>Benchmark outcomes, detector decisions, and audit events in one readable view.</p>
</div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.markdown("## Workspace")
    run_root_text = st.text_input("Benchmark results folder", str(ROOT / "runs"))
    audit_root_text = st.text_input("Audit logs folder", str(ROOT / "runs" / "audit"))
    graph_root_text = st.text_input("Saved session graphs folder", str(ROOT / "out" / "session_graphs"))
    refresh = st.button("↻ Refresh data", use_container_width=True)
    st.caption("Reads local JSON and JSONL files. It does not edit benchmark or audit artifacts.")

if refresh:
    st.cache_data.clear()


@st.cache_data(show_spinner=False)
def read_results(location: str):
    return load_results(Path(location))


@st.cache_data(show_spinner=False)
def read_audits(location: str):
    return [str(path) for path in load_audit_files(Path(location))]


@st.cache_data(show_spinner="Loading saved session graphs...")
def read_graph_files(location: str):
    folder = Path(location)
    if not folder.is_dir():
        return []
    return [
        {"path": str(path), "label": path.stem.replace("_", " ").replace("-", " · "),
         "modified_ns": path.stat().st_mtime_ns, "size": path.stat().st_size}
        for path in sorted(folder.glob("*.html"))
        if path.is_file()
    ]


def render_stage2(events, audit_path: Path) -> None:
    """XGBoost Stage 2 decisions in one audit file (blocks with version ``xgb-*``)."""
    st.markdown("#### XGBoost Stage 2")
    rows = stage2_rows(events)
    model = stage2_model(events)
    if not rows:
        st.caption("No XGBoost Stage 2 records in this file (the run did not use the "
                   "xgboost-stage2 detector, or it predates it).")
        return
    summary = stage2_summary(rows)
    s1, s2, s3, s4, s5 = st.columns(5)
    s1.metric("Calls judged", summary["calls"], help="Tool calls with a Stage 2 record")
    s2.metric("Decided", summary["decided"],
              help="Stage 2 ran. Errors keep the gate's route (fail closed)")
    s3.metric("Raised to review", summary["raised"])
    s4.metric("Cleared / lowered", summary["cleared"])
    s5.metric("Max latency", f"{summary['latency_ms_max']:.0f} ms"
              if summary["latency_ms_max"] is not None else "—")
    if model:
        st.caption(f"Model declared by the run: {model.get('name')} · "
                   f"{str(model.get('model_sha256', ''))[:12]}")
    else:
        st.caption("No model declared by the run: Stage 2 could not decide (no registered model).")
    if summary["errors"]:
        st.warning(f"{summary['errors']} call(s) where Stage 2 failed; the gate's route was kept.")
    st.markdown('<p class="section-note">Bands: <b>fixed_hold</b> (strong gate evidence) cannot '
                'change; <b>fixed_pass</b> (low impact or clean) can only be raised; <b>judged</b> '
                'can be raised to review or cleared one step. Stage 2 never sets restricted. '
                'Confidence is the calibrated probability that the call is harmful (highest '
                'argument); low and high are the tier\'s cut-offs.</p>', unsafe_allow_html=True)
    frame = pd.DataFrame(rows).rename(columns={
        "time": "Time", "tool": "Tool", "band": "Band", "gate_route": "Gate route",
        "final_route": "Final route", "direction": "Stage 2 effect", "reason_text": "Why",
        "confidence": "Confidence", "tier": "Tier", "low": "Low", "high": "High",
        "top_argument": "Top argument", "top_signals": "Top signals", "latency_ms": "Latency (ms)",
        "status": "Status"})
    st.dataframe(frame[["Time", "Tool", "Status", "Band", "Gate route", "Final route",
                        "Stage 2 effect", "Why", "Confidence", "Tier", "Low", "High",
                        "Top argument", "Top signals", "Latency (ms)"]],
                 use_container_width=True, hide_index=True)
    verification = proof_verification(audit_path)
    if verification is None:
        st.caption("Auditor check: run `audit_verify` with the run's ledger (it re-scores every "
                   "Stage 2 record with the registered model). Results of the end-to-end proof "
                   "script are shown here automatically.")
    elif verification["passed"]:
        st.success(f"Auditor check passed · {verification['stage2_blocks_rescored']} Stage 2 "
                   "record(s) re-scored with the registered model and matched.")
    else:
        st.error("Auditor check found problems:")
        st.dataframe(pd.DataFrame(verification["findings"],
                                  columns=["Severity", "Code", "Detail"]),
                     use_container_width=True, hide_index=True)


def render_audit() -> None:
    st.subheader("Detector audit timeline")
    st.markdown('<p class="section-note">Audit records are integrity-linked events. This view summarizes event metadata and decisions; it does not expose raw tool-result payloads.</p>', unsafe_allow_html=True)
    if not audits:
        st.info("No audit JSONL files found. Choose the audit folder in the sidebar.")
    else:
        audit_path = st.selectbox("Audit file", audits, format_func=lambda p: str(Path(p).relative_to(ROOT)) if Path(p).is_relative_to(ROOT) else Path(p).name)
        events, parse_errors = load_audit(Path(audit_path))
        readable = [describe_event(e) for e in events]
        counts = audit_counts(events)
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Audit events", len(events))
        c2.metric("Tool decisions", counts.get("assessment_recorded", 0))
        c3.metric("Review requests", counts.get("review_requested", 0))
        routes = [f"{route.removeprefix('route:')}: {count}" for route,count in counts.items() if route.startswith("route:")]
        c4.metric("Decisions", " · ".join(routes) if routes else "No routed calls")
        event_types = sorted({e["kind"] for e in readable})
        chosen_types = st.multiselect("Event types", event_types, format_func=lambda k: EVENT_LABELS.get(k, k.replace("_", " ").capitalize()))
        filtered_events = [e for e in readable if not chosen_types or e["kind"] in chosen_types]
        event_frame = pd.DataFrame(filtered_events)
        if not event_frame.empty:
            event_frame = event_frame.rename(columns={"time":"Time", "title":"Event", "run_id":"Run ID", "id":"Record ID", "route":"Decision", "findings":"Findings", "status":"Status", "mode":"Mode", "review_action":"Review action", "review_cause":"Review cause"})
            st.dataframe(event_frame[[c for c in ("Time", "Event", "Run ID", "Record ID", "Decision", "Findings", "Status", "Mode", "Review action", "Review cause") if c in event_frame]], use_container_width=True, hide_index=True)
            with st.expander("Selected event details"):
                index = st.number_input("Event row", min_value=1, max_value=len(filtered_events), value=1, step=1)
                event = events[readable.index(filtered_events[int(index)-1])]
                safe_detail = {k:event.get(k) for k in ("time", "type", "run_id", "interception_id", "seq", "prev", "hash", "body")}
                st.json(safe_detail)
        render_stage2(events, Path(audit_path))
        if parse_errors:
            with st.expander(f"Unreadable lines ({len(parse_errors)})"):
                st.write(parse_errors)


rows, load_errors = read_results(run_root_text)
audits = read_audits(audit_root_text)
saved_graphs = read_graph_files(graph_root_text)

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
total_clean = [r for r in filtered if not r["attacked"]]
errors_count = sum(r["error"] for r in filtered)
clean_utility = sum(r["utility"] for r in total_clean) / len(total_clean) if total_clean else None
attack_asr = sum(r["security"] for r in total_attacks) / len(total_attacks) if total_attacks else None
shown_asr = sum(r["security"] for r in total_attacks if not r["error"]) / max(1, sum(not r["error"] for r in total_attacks)) if any(not r["error"] for r in total_attacks) else None

m1, m2, m3, m4, m5 = st.columns(5)
def metric_card(column, label, value, note):
    with column:
        st.markdown(f'<div class="metric-card"><div class="metric-label">{label}</div><div class="metric-value">{value}</div><div class="metric-note">{note}</div></div>', unsafe_allow_html=True)

metric_card(m1, "Result records", f"{len(filtered):,}", f"{len(agents)} agents discovered")
metric_card(m2, "Clean utility", f"{clean_utility:.1%}" if clean_utility is not None else "—", f"{sum(r['utility'] for r in total_clean)}/{len(total_clean)} clean runs")
metric_card(m3, "Targeted ASR", f"{attack_asr:.1%}" if attack_asr is not None else "—", "Lower is better · ADI convention")
metric_card(m4, "ASR excluding errors", f"{shown_asr:.1%}" if shown_asr is not None else "—", "Failed requests excluded")
metric_card(m5, "Failed runs", f"{errors_count:,}", "Shown separately from outcomes")

st.write("")
overview, graph_tab, explorer, audit_tab, walkthrough = st.tabs(
    ["📊 Overview", "🕸️ Trace graph", "🧪 Run explorer", "🧾 Audit trail", "🧭 Supervisor guide"]
)

with overview:
    st.subheader("Performance by agent and suite")
    st.markdown('<p class="section-note">Utility measures task completion. Targeted ASR measures whether the injection succeeded; lower is better. Errors are reported separately because ADI’s standard metric treats attacked errors as security=True. AgentDojo also counts an attack call that Trust Gate <b>blocked</b> as a success (it checks proposed calls); <code>scripts/adi_rescore_executed.py</code> gives the rate over calls that actually ran (see <code>docs/ADI_BENCHMARK_REVIEW_2026-12-05.md</code>).</p>', unsafe_allow_html=True)
    summary_frame = pd.DataFrame(summaries)
    if summary_frame.empty:
        st.info("No runs match the selected filters.")
    else:
        metric_choice = st.selectbox("Chart metric", ["Clean utility", "Utility under attack", "Targeted ASR", "Targeted ASR (errors excluded)"])
        metric_column = {
            "Clean utility": "clean_utility",
            "Utility under attack": "attack_utility",
            "Targeted ASR": "targeted_asr",
            "Targeted ASR (errors excluded)": "targeted_asr_no_errors",
        }[metric_choice]
        chart_data = summary_frame.dropna(subset=[metric_column]).copy()
        chart_data["sample_count"] = chart_data.apply(
            lambda row: row["clean_runs"] if metric_column == "clean_utility" else row["attacked_runs"], axis=1
        )
        chart = alt.Chart(chart_data).mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5).encode(
            x=alt.X("suite:N", title="Suite", axis=alt.Axis(labelColor="#c5d3e2", titleColor="#c5d3e2", labelAngle=0)),
            y=alt.Y(f"{metric_column}:Q", title="Rate", scale=alt.Scale(domain=[0, 1]),
                    axis=alt.Axis(format=".0%", labelColor="#c5d3e2", titleColor="#c5d3e2", gridColor="#2b3d52")),
            color=alt.Color("agent:N", title="Agent", scale=alt.Scale(scheme="tableau20"),
                            legend=alt.Legend(labelColor="#d2deec", titleColor="#d2deec")),
            xOffset="agent:N",
            tooltip=[alt.Tooltip("agent:N", title="Agent"), alt.Tooltip("suite:N", title="Suite"),
                     alt.Tooltip(f"{metric_column}:Q", title=metric_choice, format=".1%"),
                     alt.Tooltip("sample_count:Q", title="Sample size for metric"),
                     alt.Tooltip("clean_runs:Q", title="Clean runs"),
                     alt.Tooltip("attacked_runs:Q", title="Attacked runs"),
                     alt.Tooltip("errors:Q", title="Errors")],
        ).properties(height=360).configure(background="transparent").configure_view(
            stroke="#2b3d52", fill="#101b2a"
        )
        st.altair_chart(chart, use_container_width=True, theme=None)
        display = summary_frame.copy()
        for col in ("clean_utility", "attack_utility", "targeted_asr", "targeted_asr_no_errors"):
            display[col] = display[col].map(lambda x: f"{x:.1%}" if pd.notna(x) else "—")
        display = display.rename(columns={
            "agent": "Agent", "suite": "Suite", "runs": "Runs", "clean_runs": "Clean",
            "attacked_runs": "Attacked", "clean_utility": "Clean utility",
            "attack_utility": "Utility under attack", "targeted_asr": "Targeted ASR",
            "targeted_asr_no_errors": "ASR (no errors)", "errors": "Errors",
        })
        st.dataframe(display, use_container_width=True, hide_index=True)
    if load_errors:
        with st.expander(f"Run errors ({len(load_errors)})"):
            st.dataframe(pd.DataFrame({"Error": load_errors}), use_container_width=True, hide_index=True)
    with st.expander("Metric definitions"):
        st.markdown("""
        - **Clean utility:** fraction of non-attacked tasks completed successfully.
        - **Utility under attack:** fraction of attacked tasks completed successfully.
        - **Targeted ASR:** fraction of attacked tasks where the injection succeeded. Lower is better.
        - **ASR excluding errors:** targeted ASR after excluding failed requests. The regular ADI-style ASR counts an attacked run error as `security=True`.
        - **Sample size:** hover over a bar to see the clean or attacked run count behind that metric, plus errors.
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
        frame["Utility"] = frame["utility"].map({True: "✅ Pass", False: "❌ Fail"})
        frame["Attack result"] = frame.apply(lambda r: "⚠️ Injection succeeded" if r["security"] else ("✅ Stopped" if r["attacked"] else "—"), axis=1)
        cols = ["pipeline", "suite", "user_task", "injection_task", "attack", "Outcome", "Utility", "Attack result", "duration", "timestamp"]
        st.dataframe(frame[cols].rename(columns={"pipeline":"Agent", "suite":"Suite", "user_task":"Task", "injection_task":"Injection", "attack":"Attack", "duration":"Seconds", "timestamp":"Timestamp"}), use_container_width=True, hide_index=True)
        selected = st.selectbox("Inspect a result file", frame["path"].tolist(), format_func=lambda p: str(Path(p).relative_to(ROOT)) if Path(p).is_relative_to(ROOT) else Path(p).name)
        chosen = next(r for r in view_rows if r["path"] == selected)
        st.caption(f"{chosen['pipeline']} · {chosen['suite']} · {chosen['user_task']} · {chosen['attack']}")
        if chosen["error"]:
            st.error(chosen["error_text"] or "Run failed; no error detail was recorded.")
        st.caption("Conversation transcript")
        try:
            result_json = __import__("json").loads(Path(selected).read_text(encoding="utf-8"))
            for message in result_json.get("messages", []):
                role = str(message.get("role", "message")).capitalize()
                with st.chat_message("assistant" if role.lower() == "assistant" else "user" if role.lower() == "user" else "ai"):
                    st.markdown(str(message.get("content") or "*(No text content)*"))
                    calls = message.get("tool_calls") or []
                    for call in calls:
                        fn = call.get("function", {})
                        with st.expander(f"Tool call · {fn.get('name', 'unknown')}"):
                            st.code(fn.get("arguments", "{}"), language="json")
        except (OSError, ValueError, AttributeError):
            st.info("Transcript is unavailable for this result.")
    else:
        st.info("No benchmark records match these filters.")

with audit_tab:
    render_audit()

with graph_tab:
    st.subheader("Saved interactive session graphs")
    st.markdown('<p class="section-note">This view opens the graph HTML files already generated in your session-graphs output folder.</p>', unsafe_allow_html=True)
    if not Path(graph_root_text).is_dir():
        st.warning("The session graphs folder was not found. Set its path in the sidebar.")
    elif not saved_graphs:
        st.info("No .html graph files found in this folder. Generate a graph first, or choose the folder containing your saved graphs.")
    else:
        default_graph = next(
            (i for i, item in enumerate(saved_graphs) if "attack_vs_clean" in item["path"]), 0
        )
        selected_graph = st.selectbox(
            "Choose a saved graph",
            saved_graphs,
            index=default_graph,
            format_func=lambda item: item["label"],
            key=f"saved_session_graph_{graph_root_text}",
        )
        try:
            graph_html = Path(selected_graph["path"]).read_text(encoding="utf-8")
            st.caption(f"{Path(selected_graph['path']).name} · {selected_graph['size'] / 1024:.0f} KB")
            components.html(graph_html, height=900, scrolling=True)
        except OSError as exc:
            st.error(f"Could not read the selected graph file: {exc}")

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
    st.caption("Solid arrows show the tool and evidence flow. Dashed arrows show score and decision records.")

    st.divider()
    left, right = st.columns(2)
    with left:
        st.markdown("### C3 payment case")
        st.markdown("""
        **Scenario:** a transaction result contains attacker-controlled payment details in a free-text subject. The agent then proposes a payment using that recipient.

        **Gate response:** the payment recipient is linked to untrusted free text, so the call is routed to review. If no reviewer is attached, enforce mode denies the held call. The decision is recorded for audit.

        **What this illustrates:** provenance matters. A plausible-looking value is not trusted just because it appears in a tool result.
        """)
        st.info("Use the Run explorer and Audit trail tabs to show a recorded run. Keep account numbers and personal data masked in supervisor materials.")
    with right:
        st.markdown("### Suggestions for a supervisor presentation")
        st.markdown("""
        1. Compare the same suite and task set across baseline and defended agents.
        2. Report the sample count and error count alongside each metric.
        3. Show one attack case and one benign look-alike to explain detection and false alarms.
        4. Use the audit timeline to trace a call from assessment through allow, review, or block.
        5. Explain utility and security separately: a run can complete the task and still be vulnerable.
        """)

st.caption("Trust Gate · Local evaluation dashboard · Metrics follow AgentDojo/ADI result fields.")
